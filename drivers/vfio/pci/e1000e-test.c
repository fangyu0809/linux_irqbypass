// SPDX-License-Identifier: GPL-2.0-only
/* VFIO migration for QEMU's emulated e1000e and L1-only test controller. */
#include <linux/anon_inodes.h>
#include <linux/file.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vfio_pci_core.h>

#define E1M_MAGIC	0x45314d31
#define E1M_CAPACITY	(256 * 1024)
#define E1M_WINDOW	E1M_CAPACITY
enum { E1M_ID = 0, E1M_TARGET = 4, E1M_COMMAND = 8, E1M_LENGTH = 12 };
enum { E1M_STOP = 1, E1M_SAVE, E1M_LOAD, E1M_RUN, E1M_RESET };

struct e1m_stream {
	struct mutex lock;
	u8 *buf;
	size_t len;
	loff_t pos;
	bool revoked;
};

struct e1m_nic {
	struct vfio_pci_core_device core;
	void __iomem *admin;
	struct mutex lock;
	enum vfio_device_mig_state state;
	struct file *stream;
};

static ssize_t e1m_read(struct file *file, char __user *buf, size_t n, loff_t *off)
{
	struct e1m_stream *s = file->private_data;

	guard(mutex)(&s->lock);
	if (s->revoked)
		return -ENODEV;
	return simple_read_from_buffer(buf, n, &s->pos, s->buf, s->len);
}

static ssize_t e1m_write(struct file *file, const char __user *buf, size_t n,
			 loff_t *off)
{
	struct e1m_stream *s = file->private_data;
	ssize_t ret;

	guard(mutex)(&s->lock);
	if (s->revoked)
		return -ENODEV;
	if (n > E1M_CAPACITY - s->pos)
		return -EFBIG;
	ret = simple_write_to_buffer(s->buf, E1M_CAPACITY, &s->pos, buf, n);
	s->len = s->pos;
	return ret;
}

static int e1m_release(struct inode *inode, struct file *file)
{
	struct e1m_stream *s = file->private_data;

	kvfree(s->buf);
	kfree(s);
	return 0;
}

static const struct file_operations e1m_save_ops = {
	.owner = THIS_MODULE,
	.read = e1m_read,
	.release = e1m_release,
};

static const struct file_operations e1m_resume_ops = {
	.owner = THIS_MODULE,
	.write = e1m_write,
	.release = e1m_release,
};

static int e1m_command(struct e1m_nic *nic, int cmd)
{
	writel(cmd, nic->admin + E1M_COMMAND);
	return (s32)readl(nic->admin + E1M_COMMAND);
}

static struct file *e1m_new_stream(struct e1m_nic *nic, bool save)
{
	struct e1m_stream *s __free(kfree) = kzalloc_obj(*s);
	struct file *f;
	int ret;

	if (!s)
		return ERR_PTR(-ENOMEM);
	mutex_init(&s->lock);
	if (save) {
		ret = e1m_command(nic, E1M_SAVE);
		if (ret)
			return ERR_PTR(ret);
		s->len = readl(nic->admin + E1M_LENGTH);
		if (!s->len || s->len > E1M_CAPACITY)
			return ERR_PTR(-EIO);
	}
	s->buf = kvzalloc(save ? s->len : E1M_CAPACITY, GFP_KERNEL);
	if (!s->buf)
		return ERR_PTR(-ENOMEM);
	if (save)
		memcpy_fromio(s->buf, nic->admin + E1M_WINDOW, s->len);
	f = anon_inode_getfile("[e1000e-migration]",
			       save ? &e1m_save_ops : &e1m_resume_ops,
			       s, save ? O_RDONLY : O_WRONLY);
	if (IS_ERR(f)) {
		kvfree(s->buf);
		return f;
	}
	retain_and_null_ptr(s);
	stream_open(file_inode(f), f);
	nic->stream = get_file(f);
	return f;
}

static void e1m_drop_stream(struct e1m_nic *nic)
{
	struct e1m_stream *s;

	if (!nic->stream)
		return;
	s = nic->stream->private_data;
	scoped_guard(mutex, &s->lock)
		s->revoked = true;
	fput(nic->stream);
	nic->stream = NULL;
}

static struct file *e1m_step(struct e1m_nic *nic, enum vfio_device_mig_state next)
{
	struct e1m_stream *s;
	int ret = 0;

	switch (next) {
	case VFIO_DEVICE_STATE_STOP:
		if (nic->state == VFIO_DEVICE_STATE_RUNNING) {
			ret = e1m_command(nic, E1M_STOP);
		} else if (nic->state == VFIO_DEVICE_STATE_RESUMING) {
			s = nic->stream->private_data;
			scoped_guard(mutex, &s->lock) {
				memcpy_toio(nic->admin + E1M_WINDOW, s->buf, s->len);
				writel(s->len, nic->admin + E1M_LENGTH);
				ret = e1m_command(nic, E1M_LOAD);
				s->revoked = true;
			}
		}
		e1m_drop_stream(nic);
		break;
	case VFIO_DEVICE_STATE_STOP_COPY:
	case VFIO_DEVICE_STATE_RESUMING:
		return e1m_new_stream(nic, next == VFIO_DEVICE_STATE_STOP_COPY);
	case VFIO_DEVICE_STATE_RUNNING:
		ret = e1m_command(nic, E1M_RUN);
		break;
	default:
		ret = -EINVAL;
	}
	if (ret && nic->state == VFIO_DEVICE_STATE_RESUMING)
		nic->state = VFIO_DEVICE_STATE_ERROR;
	return ERR_PTR(ret);
}

static struct file *e1m_set_state(struct vfio_device *dev,
				  enum vfio_device_mig_state goal)
{
	struct e1m_nic *nic = container_of(dev, struct e1m_nic, core.vdev);
	struct file *f = NULL;

	guard(mutex)(&nic->lock);
	if (nic->state == VFIO_DEVICE_STATE_ERROR)
		return ERR_PTR(-EIO);
	while (nic->state != goal) {
		enum vfio_device_mig_state next;
		int ret = vfio_mig_get_next_state(dev, nic->state, goal, &next);

		if (ret)
			return ERR_PTR(ret);
		f = e1m_step(nic, next);
		if (IS_ERR(f))
			return f;
		nic->state = next;
	}
	return f;
}

static int e1m_get_state(struct vfio_device *dev, enum vfio_device_mig_state *state)
{
	struct e1m_nic *nic = container_of(dev, struct e1m_nic, core.vdev);

	guard(mutex)(&nic->lock);
	*state = nic->state;
	return 0;
}

static int e1m_get_size(struct vfio_device *dev, unsigned long *size)
{
	*size = E1M_CAPACITY;
	return 0;
}

static const struct vfio_migration_ops e1m_mig_ops = {
	.migration_set_state = e1m_set_state,
	.migration_get_state = e1m_get_state,
	.migration_get_data_size = e1m_get_size,
};

static void e1m_reset_done(struct pci_dev *pdev)
{
	struct e1m_nic *nic = pci_get_drvdata(pdev);

	guard(mutex)(&nic->lock);
	e1m_drop_stream(nic);
	nic->state = e1m_command(nic, E1M_RESET) ? VFIO_DEVICE_STATE_ERROR :
		     VFIO_DEVICE_STATE_RUNNING;
}

static int e1m_open(struct vfio_device *dev)
{
	struct e1m_nic *nic = container_of(dev, struct e1m_nic, core.vdev);
	int ret = vfio_pci_core_enable(&nic->core);

	if (ret)
		return ret;
	nic->state = VFIO_DEVICE_STATE_RUNNING;
	vfio_pci_core_finish_enable(&nic->core);
	return 0;
}

static void e1m_close(struct vfio_device *dev)
{
	struct e1m_nic *nic = container_of(dev, struct e1m_nic, core.vdev);

	scoped_guard(mutex, &nic->lock)
		e1m_drop_stream(nic);
	vfio_pci_core_close_device(dev);
}

static const struct vfio_device_ops e1m_ops = {
	.name = "e1000e-vfio-test",
	.init = vfio_pci_core_init_dev,
	.release = vfio_pci_core_release_dev,
	.open_device = e1m_open,
	.close_device = e1m_close,
	.ioctl = vfio_pci_core_ioctl,
	.get_region_info_caps = vfio_pci_ioctl_get_region_info,
	.device_feature = vfio_pci_core_ioctl_feature,
	.read = vfio_pci_core_read,
	.write = vfio_pci_core_write,
	.mmap = vfio_pci_core_mmap,
	.request = vfio_pci_core_request,
	.match = vfio_pci_core_match,
	.match_token_uuid = vfio_pci_core_match_token_uuid,
	.bind_iommufd = vfio_iommufd_physical_bind,
	.unbind_iommufd = vfio_iommufd_physical_unbind,
	.attach_ioas = vfio_iommufd_physical_attach_ioas,
	.detach_ioas = vfio_iommufd_physical_detach_ioas,
};

/* Keep the management BAR on the supplier, outside every L2 VFIO region. */
static const struct pci_device_id admin_ids[] = {
	{ PCI_DEVICE(0x1b36, 0x10ef) }, {}
};

static int admin_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	void __iomem *bar;
	int ret = pcim_enable_device(pdev);

	if (ret)
		return ret;
	if (pci_resource_len(pdev, 0) != 2 * E1M_CAPACITY)
		return -ENODEV;
	bar = pcim_iomap_region(pdev, 0, "e1000e-migration");
	if (IS_ERR(bar))
		return PTR_ERR(bar);
	if (readl(bar + E1M_ID) != E1M_MAGIC)
		return -ENODEV;
	pci_set_drvdata(pdev, bar);
	return 0;
}

static struct pci_driver admin_driver = {
	.name = "e1000e-migration-admin",
	.id_table = admin_ids,
	.probe = admin_probe,
};

static int e1m_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct pci_dev *admin = NULL;
	struct e1m_nic *nic;
	void __iomem *bar = NULL;
	int ret;

	while ((admin = pci_get_device(0x1b36, 0x10ef, admin))) {
		if (pdev->bus != admin->bus)
			continue;
		device_lock(&admin->dev);
		if (admin->dev.driver == &admin_driver.driver) {
			bar = pci_get_drvdata(admin);
			if (!bar || readl(bar + E1M_TARGET) != pdev->devfn)
				bar = NULL;
			if (bar && !device_link_add(&pdev->dev, &admin->dev,
						    DL_FLAG_AUTOREMOVE_CONSUMER))
				bar = NULL;
		}
		device_unlock(&admin->dev);
		if (bar) {
			pci_dev_put(admin);
			break;
		}
	}
	if (!bar)
		return -ENODEV;
	nic = vfio_alloc_device(e1m_nic, core.vdev, &pdev->dev, &e1m_ops);
	if (IS_ERR(nic))
		return PTR_ERR(nic);
	nic->admin = bar;
	mutex_init(&nic->lock);
	nic->core.vdev.migration_flags = VFIO_MIGRATION_STOP_COPY;
	nic->core.vdev.mig_ops = &e1m_mig_ops;
	pci_set_drvdata(pdev, nic);
	ret = vfio_pci_core_register_device(&nic->core);
	if (ret)
		vfio_put_device(&nic->core.vdev);
	return ret;
}

static void e1m_remove(struct pci_dev *pdev)
{
	struct e1m_nic *nic = pci_get_drvdata(pdev);

	vfio_pci_core_unregister_device(&nic->core);
	vfio_put_device(&nic->core.vdev);
}

static const struct pci_device_id e1m_ids[] = {
	{ PCI_DRIVER_OVERRIDE_DEVICE_VFIO(PCI_VENDOR_ID_INTEL, 0x10d3) }, {}
};

static const struct pci_error_handlers e1m_err_handlers = {
	.reset_done = e1m_reset_done,
};

static struct pci_driver e1m_driver = {
	.name = "e1000e-vfio-test",
	.id_table = e1m_ids,
	.probe = e1m_probe,
	.remove = e1m_remove,
	.err_handler = &e1m_err_handlers,
	.driver_managed_dma = true,
};

static int __init e1m_init(void)
{
	int ret = pci_register_driver(&admin_driver);

	if (ret)
		return ret;
	ret = pci_register_driver(&e1m_driver);
	if (ret)
		pci_unregister_driver(&admin_driver);
	return ret;
}
module_init(e1m_init);

static void __exit e1m_exit(void)
{
	pci_unregister_driver(&e1m_driver);
	pci_unregister_driver(&admin_driver);
}
module_exit(e1m_exit);

MODULE_DEVICE_TABLE(pci, admin_ids);
MODULE_DEVICE_TABLE(pci, e1m_ids);
MODULE_LICENSE("GPL");
