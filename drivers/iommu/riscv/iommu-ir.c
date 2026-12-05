// SPDX-License-Identifier: GPL-2.0-only
/*
 * IOMMU Interrupt Remapping
 *
 * Copyright (c) 2026 Qualcomm Technologies, Inc.
 */
#include <linux/cleanup.h>
#include <linux/irqchip/riscv-imsic.h>
#include <linux/msi.h>
#include <linux/slab.h>

#include "iommu.h"

static_assert(sizeof(struct riscv_iommu_msipte) == RISCV_IOMMU_IR_MSI_PTE_SIZE);

static int riscv_iommu_ir_irq_set_affinity(struct irq_data *data,
					   const struct cpumask *mask, bool force)
{
	if (irqd_is_forwarded_to_vcpu(data))
		return -EINVAL;

	return irq_chip_set_affinity_parent(data, mask, force);
}

/* IOMMU extract (RISC-V IOMMU spec section 2.3.3) applied to the two-run IMSIC topology */
static size_t riscv_iommu_ir_extract(u64 value, u64 mask)
{
	/* Separate the optional group index from the low guest and hart indices. */
	u64 upper_mask = mask & (mask + 1);
	u64 lower_mask = mask ^ upper_mask;
	unsigned int shift;

	if (!upper_mask)
		return value & lower_mask;

	shift = __ffs64(upper_mask) - fls64(lower_mask);
	return (value & lower_mask) | ((value & upper_mask) >> shift);
}

static size_t riscv_iommu_ir_nr_ptes(u64 msi_addr_mask)
{
	return riscv_iommu_ir_extract(msi_addr_mask, msi_addr_mask) + 1;
}

static int riscv_iommu_ir_validate_target(const struct riscv_iommu_ir_vm *vm,
					  const struct riscv_iommu_ir_target *target,
					  u64 *required_caps)
{
	u64 addr = target->gpa >> IMSIC_MMIO_PAGE_SHIFT;

	if (!IS_ALIGNED(target->gpa, IMSIC_MMIO_PAGE_SZ) ||
	    (addr & ~vm->msi_addr_mask) != vm->msi_addr_pattern)
		return -EINVAL;

	switch (target->type) {
	case RISCV_IOMMU_IR_TARGET_INVALID:
		break;
	case RISCV_IOMMU_IR_TARGET_IMSIC:
		if (!IS_ALIGNED(target->hpa, IMSIC_MMIO_PAGE_SZ) ||
		    (target->hpa >> IMSIC_MMIO_PAGE_SHIFT) > FIELD_MAX(RISCV_IOMMU_MSIPTE_PPN))
			return -EINVAL;
		*required_caps |= RISCV_IOMMU_CAPABILITIES_MSI_FLAT;
		break;
	case RISCV_IOMMU_IR_TARGET_MRIF:
		if (!IS_ALIGNED(target->mrif_hpa, SZ_512) ||
		    (target->mrif_hpa >> 9) > FIELD_MAX(RISCV_IOMMU_MSIPTE_MRIF_ADDR) ||
		    !IS_ALIGNED(target->notice_hpa, IMSIC_MMIO_PAGE_SZ) ||
		    (target->notice_hpa >> IMSIC_MMIO_PAGE_SHIFT) >
			FIELD_MAX(RISCV_IOMMU_MSIPTE_MRIF_NPPN) ||
		    target->notice_id >= IMSIC_MAX_ID)
			return -EINVAL;
		*required_caps |= RISCV_IOMMU_CAPABILITIES_MSI_FLAT |
				  RISCV_IOMMU_CAPABILITIES_MSI_MRIF;
		break;
	default:
		return -EINVAL;
	}

	return 0;
}

static void riscv_iommu_ir_set_target(struct riscv_iommu_msipte *msipte,
				      const struct riscv_iommu_ir_target *target)
{
	switch (target->type) {
	case RISCV_IOMMU_IR_TARGET_IMSIC:
		riscv_iommu_msipte_set_basic(msipte, target->hpa);
		break;
	case RISCV_IOMMU_IR_TARGET_MRIF:
		riscv_iommu_msipte_set_mrif(msipte, target->mrif_hpa,
					    target->notice_hpa, target->notice_id);
		break;
	default:
		riscv_iommu_msipte_clear(msipte);
		break;
	}
}

static struct riscv_iommu_msipte *riscv_iommu_ir_msipte(struct riscv_iommu_ir_vm *vm, u64 gpa)
{
	struct riscv_iommu_msipte *root = vm->msi_table;

	return &root[riscv_iommu_ir_extract(gpa >> IMSIC_MMIO_PAGE_SHIFT, vm->msi_addr_mask)];
}

/*
 * Forwarding starts for the VM: no S2 uses its table, so validate the table
 * and its geometry and rebuild it from the targets.
 */
static int riscv_iommu_ir_vm_activate(struct riscv_iommu_ir_vm *vm)
{
	u64 required_caps = RISCV_IOMMU_CAPABILITIES_MSI_FLAT;
	u64 pattern = vm->msi_addr_pattern;
	u64 mask = vm->msi_addr_mask;
	unsigned int nr_mrif_entries = 0;
	phys_addr_t table_pa;
	size_t nr_ptes, size;
	int ret;

	lockdep_assert_held(&vm->lock);

	if ((pattern & mask) || ((pattern | mask) & ~RISCV_IOMMU_DC_MSI_ADDR_MASK))
		return -EINVAL;

	/*
	 * riscv_iommu_ir_extract() requires the mask to contain the low
	 * guest/hart index run and at most one additional group index run.
	 */
	mask &= mask + 1;
	if (mask) {
		mask >>= __ffs64(mask);
		if (mask & (mask + 1))
			return -EINVAL;
	}

	nr_ptes = riscv_iommu_ir_nr_ptes(vm->msi_addr_mask);
	size = array_size(nr_ptes, sizeof(struct riscv_iommu_msipte));
	if (!vm->msi_table || size == SIZE_MAX || vm->msi_table_size < size)
		return -EINVAL;

	table_pa = virt_to_phys(vm->msi_table);
	if (!IS_ALIGNED(table_pa, max_t(size_t, SZ_4K, size)) ||
	    (table_pa >> IMSIC_MMIO_PAGE_SHIFT) > FIELD_MAX(RISCV_IOMMU_DC_MSIPTP_PPN))
		return -EINVAL;

	if (!vm->targets || !vm->nr_targets || vm->nr_targets > nr_ptes)
		return -EINVAL;

	memset(vm->msi_table, 0, size);
	for (unsigned int i = 0; i < vm->nr_targets; i++) {
		const struct riscv_iommu_ir_target *target = &vm->targets[i];
		struct riscv_iommu_msipte *msipte;

		ret = riscv_iommu_ir_validate_target(vm, target, &required_caps);
		if (ret)
			goto err;

		if (target->type == RISCV_IOMMU_IR_TARGET_INVALID)
			continue;

		/* An entry already populated in the cleared table is a duplicate. */
		msipte = riscv_iommu_ir_msipte(vm, target->gpa);
		if (msipte->pte || msipte->mrif_info) {
			ret = -EINVAL;
			goto err;
		}

		riscv_iommu_ir_set_target(msipte, target);
		if (target->type == RISCV_IOMMU_IR_TARGET_MRIF)
			nr_mrif_entries++;
	}

	vm->required_caps = required_caps;
	vm->nr_mrif_entries = nr_mrif_entries;
	return 0;

err:
	memset(vm->msi_table, 0, size);
	return ret;
}

/* Does the device's IOMMU support what the VM's entries need? */
static bool riscv_iommu_ir_caps_supported(struct riscv_iommu_info *info, u64 required_caps)
{
	struct riscv_iommu_device *iommu = dev_to_iommu(info->dev);

	return (iommu->caps & required_caps) == required_caps;
}

/*
 * Raise the IOMMU capabilities the VM's entries need, after checking that the
 * IOMMU of every device with forwarded IRQs supports them, including devices
 * that are blocked and will come back. Other devices of S2 domains using the
 * table don't deliver through it.
 */
static int riscv_iommu_ir_vm_require_caps(struct riscv_iommu_ir_vm *vm, u64 required_caps)
{
	u64 new_caps = required_caps & ~vm->required_caps;
	struct riscv_iommu_info *info;

	lockdep_assert_held(&vm->lock);

	if (!new_caps)
		return 0;

	list_for_each_entry(info, &vm->devices, vm_node) {
		if (!riscv_iommu_ir_caps_supported(info, new_caps))
			return -EOPNOTSUPP;
	}

	vm->required_caps |= new_caps;
	return 0;
}

/* Invalidate a table entry for every S2 using the VM's table. */
static void riscv_iommu_ir_vm_inval(struct riscv_iommu_ir_vm *vm, u64 gpa)
{
	struct riscv_iommu_msi_table *msi_table;

	lockdep_assert_held(&vm->lock);

	list_for_each_entry(msi_table, &vm->s2_domains, vm_node)
		riscv_iommu_msi_table_inval(msi_table, gpa);
}

/*
 * Update a live entry. Each step that another IOMMU must observe before the
 * next one is followed by an invalidation for every S2 using the table.
 */
static void riscv_iommu_ir_update_msipte(struct riscv_iommu_ir_vm *vm,
					 struct riscv_iommu_msipte *msipte,
					 const struct riscv_iommu_ir_target *target)
{
	u64 pte = READ_ONCE(msipte->pte);
	u64 mrif_info = READ_ONCE(msipte->mrif_info);
	bool old_valid = pte & RISCV_IOMMU_MSIPTE_V;
	bool old_mrif = old_valid &&
			FIELD_GET(RISCV_IOMMU_MSIPTE_M, pte) == RISCV_IOMMU_MSIPTE_M_MRIF;
	bool new_mrif = target->type == RISCV_IOMMU_IR_TARGET_MRIF;
	struct riscv_iommu_msipte new;

	riscv_iommu_ir_set_target(&new, target);

	if (pte == new.pte && mrif_info == new.mrif_info)
		return;

	if (old_mrif != new_mrif) {
		if (new_mrif)
			vm->nr_mrif_entries++;
		else
			vm->nr_mrif_entries--;
	}

	if (!(new.pte & RISCV_IOMMU_MSIPTE_V)) {
		/* Invalidate the entry before clearing the MRIF word it may use. */
		WRITE_ONCE(msipte->pte, 0);
		dma_wmb();
		riscv_iommu_ir_vm_inval(vm, target->gpa);
		if (mrif_info)
			WRITE_ONCE(msipte->mrif_info, 0);
		return;
	}

	if (!old_valid || (!old_mrif && new_mrif)) {
		/* An invalid or basic entry ignores mrif_info, so prepare it first. */
		WRITE_ONCE(msipte->mrif_info, new.mrif_info);
		dma_wmb();
		WRITE_ONCE(msipte->pte, new.pte);
	} else if (old_mrif && !new_mrif) {
		/* Basic mode ignores mrif_info, so switch modes before clearing it. */
		WRITE_ONCE(msipte->pte, new.pte);
		dma_wmb();
		riscv_iommu_ir_vm_inval(vm, target->gpa);
		WRITE_ONCE(msipte->mrif_info, 0);
		return;
	} else if (pte == new.pte) {
		WRITE_ONCE(msipte->mrif_info, new.mrif_info);
	} else if (mrif_info == new.mrif_info) {
		WRITE_ONCE(msipte->pte, new.pte);
	} else {
		/*
		 * Both words are active in MRIF mode, so use break-before-make.
		 * The UPDATE_TARGET contract requires producers to be quiesced.
		 */
		WRITE_ONCE(msipte->pte, 0);
		dma_wmb();
		riscv_iommu_ir_vm_inval(vm, target->gpa);
		WRITE_ONCE(msipte->mrif_info, new.mrif_info);
		dma_wmb();
		WRITE_ONCE(msipte->pte, new.pte);
	}

	dma_wmb();
	riscv_iommu_ir_vm_inval(vm, target->gpa);
}

static int riscv_iommu_ir_update_target_locked(struct riscv_iommu_ir_vm *vm,
					       const struct riscv_iommu_ir_target *target)
{
	u64 required_caps = 0;
	int ret;

	lockdep_assert_held(&vm->lock);

	ret = riscv_iommu_ir_validate_target(vm, target, &required_caps);
	if (ret)
		return ret;

	ret = riscv_iommu_ir_vm_require_caps(vm, required_caps);
	if (ret)
		return ret;

	riscv_iommu_ir_update_msipte(vm, riscv_iommu_ir_msipte(vm, target->gpa), target);

	/* Entries no longer need MRIF support once none is in MRIF mode. */
	if (!vm->nr_mrif_entries)
		vm->required_caps &= ~RISCV_IOMMU_CAPABILITIES_MSI_MRIF;
	return 0;
}

/*
 * The VM owns the table even if its last irqfd went away after a failed
 * revocation. Keep its targets reachable until hardware has stopped using it.
 */
int riscv_iommu_ir_update_vm_target(struct riscv_iommu_ir_vm *vm,
				    const struct riscv_iommu_ir_target *target)
{
	guard(raw_spinlock_irqsave)(&vm->lock);
	if (!vm->nr_forwarded_irqs)
		return 0;

	return riscv_iommu_ir_update_target_locked(vm, target);
}
EXPORT_SYMBOL_GPL(riscv_iommu_ir_update_vm_target);

/* @msi_table is the association of the S2 the device is attached to. */
static int riscv_iommu_ir_forward(struct irq_data *data, struct riscv_iommu_info *info,
				  struct riscv_iommu_ir_vm *vm,
				  struct riscv_iommu_msi_table *msi_table)
{
	bool activated = false;
	int ret;

	lockdep_assert_held(&vm->lock);
	lockdep_assert_held(&msi_table->lock);

	/* A device's forwarded IRQs belong to one VM, and an S2 serves one VM. */
	if ((info->nr_forwarded_irqs && rcu_access_pointer(info->vm) != vm) ||
	    (msi_table->vm && msi_table->vm != vm))
		return -EOPNOTSUPP;

	if (!vm->nr_forwarded_irqs) {
		ret = riscv_iommu_ir_vm_activate(vm);
		if (ret)
			return ret;
		activated = true;
	}

	if (!riscv_iommu_ir_caps_supported(info, vm->required_caps)) {
		if (activated) {
			vm->required_caps = 0;
			vm->nr_mrif_entries = 0;
		}
		return -EOPNOTSUPP;
	}

	if (!msi_table->vm)
		riscv_iommu_msi_table_join(msi_table, vm);

	if (!info->nr_forwarded_irqs++) {
		rcu_assign_pointer(info->vm, vm);
		list_add(&info->vm_node, &vm->devices);
	}
	vm->nr_forwarded_irqs++;
	irqd_set_forwarded_to_vcpu(data);

	return 0;
}

/* The VM stopped forwarding: every S2 stops using its table. */
static void riscv_iommu_ir_vm_deactivate(struct riscv_iommu_ir_vm *vm)
{
	struct riscv_iommu_msi_table *msi_table, *tmp;

	lockdep_assert_held(&vm->lock);

	list_for_each_entry_safe(msi_table, tmp, &vm->s2_domains, vm_node) {
		raw_spin_lock(&msi_table->lock);
		riscv_iommu_msi_table_leave(msi_table);
		raw_spin_unlock(&msi_table->lock);
	}
	vm->required_caps = 0;
	vm->nr_mrif_entries = 0;
}

/* Works whether or not the device is attached to an S2. */
static int riscv_iommu_ir_unforward(struct irq_data *data, struct riscv_iommu_info *info,
				    struct riscv_iommu_ir_vm *vm)
{
	lockdep_assert_held(&vm->lock);

	if (WARN_ON_ONCE(!info->nr_forwarded_irqs || !vm->nr_forwarded_irqs))
		return -EINVAL;

	if (!--info->nr_forwarded_irqs) {
		list_del(&info->vm_node);
		rcu_assign_pointer(info->vm, NULL);
	}
	if (!--vm->nr_forwarded_irqs)
		riscv_iommu_ir_vm_deactivate(vm);
	irqd_clr_forwarded_to_vcpu(data);

	return 0;
}

/* Lock the S2 association of the device's current domain, if it's an S2. */
static struct riscv_iommu_msi_table *riscv_iommu_ir_lock_msi_table(struct riscv_iommu_info *info)
{
	struct riscv_iommu_msi_table *msi_table;

	guard(rcu)();
	/*
	 * RCU keeps the S2 association alive, but the device may switch
	 * domains before it is locked. Recheck under the association lock.
	 */
	for (;;) {
		msi_table = riscv_iommu_msi_table_rcu(info);
		if (!msi_table)
			return NULL;

		raw_spin_lock(&msi_table->lock);
		if (msi_table == riscv_iommu_msi_table_rcu(info))
			return msi_table;
		raw_spin_unlock(&msi_table->lock);
	}
}

static int riscv_iommu_ir_irq_set_vcpu_affinity(struct irq_data *data, void *arg)
{
	struct riscv_iommu_ir_vcpu_info *vcpu_info = arg;
	struct riscv_iommu_msi_table *msi_table;
	struct riscv_iommu_ir_vm *vm;
	struct riscv_iommu_info *info;
	struct msi_desc *desc;
	struct device *dev;
	int ret;

	if (!vcpu_info && !irqd_is_forwarded_to_vcpu(data))
		return 0;

	if (vcpu_info &&
	    (!vcpu_info->vm ||
	     (vcpu_info->cmd != RISCV_IOMMU_IR_FORWARD &&
	      (vcpu_info->cmd != RISCV_IOMMU_IR_UPDATE_TARGET || !irqd_is_forwarded_to_vcpu(data)))))
		return -EINVAL;

	desc = irq_data_get_msi_desc(data);
	if (WARN_ON_ONCE(!desc))
		return -EINVAL;

	dev = msi_desc_to_dev(desc);
	info = dev_iommu_priv_get(dev);
	if (WARN_ON_ONCE(!info))
		return -EINVAL;

	if (vcpu_info) {
		vm = vcpu_info->vm;
	} else {
		/* The VM outlives the IRQ's forwarding. */
		scoped_guard(rcu)
			vm = rcu_dereference(info->vm);
		if (WARN_ON_ONCE(!vm))
			return -EINVAL;
	}

	raw_spin_lock(&vm->lock);

	if (!vcpu_info) {
		ret = riscv_iommu_ir_unforward(data, info, vm);
	} else if (vcpu_info->cmd == RISCV_IOMMU_IR_UPDATE_TARGET) {
		if (rcu_access_pointer(info->vm) != vm || WARN_ON_ONCE(!vm->nr_forwarded_irqs))
			ret = -EINVAL;
		else
			ret = riscv_iommu_ir_update_target_locked(vm, &vcpu_info->target);
	} else if (irqd_is_forwarded_to_vcpu(data)) {
		/* Forwarding again changes nothing, even while the device is blocked. */
		ret = rcu_access_pointer(info->vm) == vm ? 0 : -EINVAL;
	} else {
		msi_table = riscv_iommu_ir_lock_msi_table(info);
		ret = msi_table ? riscv_iommu_ir_forward(data, info, vm, msi_table) : -EOPNOTSUPP;
		if (msi_table)
			raw_spin_unlock(&msi_table->lock);
	}

	raw_spin_unlock(&vm->lock);
	return ret;
}

static struct irq_chip riscv_iommu_ir_irq_chip = {
	.name			= "IOMMU-IR",
	.irq_ack		= irq_chip_ack_parent,
	.irq_mask		= irq_chip_mask_parent,
	.irq_unmask		= irq_chip_unmask_parent,
	.irq_set_affinity	= riscv_iommu_ir_irq_set_affinity,
	.irq_set_vcpu_affinity	= riscv_iommu_ir_irq_set_vcpu_affinity,
};

/* The connected producer pins the MSI-X descriptor and its IRQ domain. */
bool riscv_iommu_irq_supports_mrif(unsigned int irq)
{
	struct irq_data *data = irq_get_irq_data(irq);
	struct riscv_iommu_info *info;
	struct msi_desc *desc;

	for (; data; data = data->parent_data)
		if (irq_data_get_irq_chip(data) == &riscv_iommu_ir_irq_chip)
			break;
	if (!data)
		return false;

	desc = irq_data_get_msi_desc(data);
	if (!desc || !desc->pci.msi_attrib.is_msix)
		return false;

	info = dev_iommu_priv_get(msi_desc_to_dev(desc));
	guard(rcu)();
	return riscv_iommu_msi_table_rcu(info) &&
	       riscv_iommu_ir_caps_supported(info, RISCV_IOMMU_CAPABILITIES_MSI_FLAT |
						   RISCV_IOMMU_CAPABILITIES_MSI_MRIF);
}
EXPORT_SYMBOL_GPL(riscv_iommu_irq_supports_mrif);

static int riscv_iommu_ir_irq_domain_alloc_irqs(struct irq_domain *irqdomain,
						unsigned int irq_base, unsigned int nr_irqs,
						void *arg)
{
	int ret;

	ret = irq_domain_alloc_irqs_parent(irqdomain, irq_base, nr_irqs, arg);
	if (ret)
		return ret;

	for (unsigned int i = 0; i < nr_irqs; i++) {
		ret = irq_domain_set_hwirq_and_chip(irqdomain, irq_base + i,
						    irq_base + i,
						    &riscv_iommu_ir_irq_chip, NULL);
		if (ret) {
			irq_domain_free_irqs_parent(irqdomain, irq_base, nr_irqs);
			return ret;
		}
	}

	return 0;
}

static const struct irq_domain_ops riscv_iommu_ir_irq_domain_ops = {
	.alloc			= riscv_iommu_ir_irq_domain_alloc_irqs,
	.free			= irq_domain_free_irqs_parent,
};

static const struct msi_parent_ops riscv_iommu_ir_msi_parent_ops = {
	.prefix			= "IR-",
	.supported_flags	= MSI_GENERIC_FLAGS_MASK |
				  MSI_FLAG_PCI_MSIX,
	.required_flags		= MSI_FLAG_USE_DEF_DOM_OPS |
				  MSI_FLAG_USE_DEF_CHIP_OPS |
				  MSI_FLAG_PCI_MSI_MASK_PARENT,
	.chip_flags		= MSI_CHIP_FLAG_SET_ACK,
	.init_dev_msi_info	= msi_parent_init_dev_msi_info,
};

static struct irq_domain *riscv_iommu_ir_irq_domain_create(struct riscv_iommu_device *iommu,
							   struct irq_domain *irqparent)
{
	char *fwname __free(kfree) = NULL;
	struct irq_domain *irqdomain;
	struct fwnode_handle *fn;

	fwname = kasprintf(GFP_KERNEL, "IOMMU-IR-%s", dev_name(iommu->dev));
	if (!fwname)
		return ERR_PTR(-ENOMEM);

	fn = irq_domain_alloc_named_fwnode(fwname);
	if (!fn)
		return ERR_PTR(-ENOMEM);

	irqdomain = irq_domain_create_hierarchy(irqparent, 0, 0, fn,
						&riscv_iommu_ir_irq_domain_ops, iommu);
	if (!irqdomain) {
		irq_domain_free_fwnode(fn);
		return ERR_PTR(-ENOMEM);
	}

	/*
	 * The RISC-V IOMMU doesn't validate MSI data, so we can't set
	 * IRQ_DOMAIN_FLAG_ISOLATED_MSI. The means VFIO requires its
	 * allow_unsafe_interrupts module parameter.
	 */
	irqdomain->flags |= IRQ_DOMAIN_FLAG_MSI_PARENT;
	irqdomain->msi_parent_ops = &riscv_iommu_ir_msi_parent_ops;
	irq_domain_update_bus_token(irqdomain, DOMAIN_BUS_MSI_REMAP);

	return irqdomain;
}

void riscv_iommu_ir_irq_domain_remove(struct riscv_iommu_device *iommu)
{
	struct irq_domain *irqdomain = iommu->irqdomain;
	struct fwnode_handle *fn;

	if (!irqdomain)
		return;

	fn = irqdomain->fwnode;
	irq_domain_remove(irqdomain);
	iommu->irqdomain = NULL;
	irq_domain_free_fwnode(fn);
}

int riscv_iommu_ir_probe_device(struct riscv_iommu_device *iommu, struct device *dev,
				struct riscv_iommu_info *info)
{
	struct irq_domain *msi_parent = dev_get_msi_domain(iommu->dev);
	struct irq_domain *irqdomain;

	info->old_msi_parent = NULL;

	if (iommu->fctl & RISCV_IOMMU_FCTL_WSI)
		msi_parent = imsic_get_base_domain();
	else if (!imsic_dev_has_imsic_msi_parent(iommu->dev))
		return 0;

	if (!msi_parent || dev_get_msi_domain(dev) != msi_parent)
		return 0;

	irqdomain = iommu->irqdomain;
	if (!irqdomain) {
		irqdomain = riscv_iommu_ir_irq_domain_create(iommu, msi_parent);
		if (IS_ERR(irqdomain))
			return PTR_ERR(irqdomain);
		iommu->irqdomain = irqdomain;
	} else if (irqdomain->parent != msi_parent) {
		return 0;
	}

	if (!device_link_add(dev, iommu->dev, DL_FLAG_AUTOREMOVE_SUPPLIER))
		return -ENODEV;

	info->old_msi_parent = msi_parent;
	dev_set_msi_domain(dev, irqdomain);

	return 0;
}

void riscv_iommu_ir_release_device(struct device *dev, struct riscv_iommu_info *info)
{
	struct riscv_iommu_ir_vm *vm;
	unsigned long flags;

	/* Revoking forwarding failed; at least don't leave the VM pointing at freed info. */
	scoped_guard(rcu) {
		vm = rcu_dereference(info->vm);
		if (WARN_ON_ONCE(vm)) {
			raw_spin_lock_irqsave(&vm->lock, flags);
			if (rcu_access_pointer(info->vm) == vm)
				list_del(&info->vm_node);
			raw_spin_unlock_irqrestore(&vm->lock, flags);
		}
	}

	if (info->old_msi_parent)
		dev_set_msi_domain(dev, info->old_msi_parent);
}
