// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2021 Western Digital Corporation or its affiliates.
 * Copyright (C) 2022 Ventana Micro Systems Inc.
 *
 * Authors:
 *	Anup Patel <apatel@ventanamicro.com>
 */

#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/cpu.h>
#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/irqchip/riscv-imsic.h>
#include <linux/kvm_host.h>
#include <linux/kvm_irqfd.h>
#include <linux/math.h>
#include <linux/spinlock.h>
#include <linux/swab.h>
#include <kvm/iodev.h>
#include <asm/csr.h>
#include <asm/kvm_mmu.h>

#define IMSIC_MAX_EIX	(IMSIC_MAX_ID / BITS_PER_TYPE(u64))

struct imsic_mrif_eix {
	unsigned long eip[BITS_PER_TYPE(u64) / BITS_PER_LONG];
	unsigned long eie[BITS_PER_TYPE(u64) / BITS_PER_LONG];
};

struct imsic_mrif {
	struct imsic_mrif_eix eix[IMSIC_MAX_EIX];
	unsigned long eithreshold;
	unsigned long eidelivery;
};

struct imsic {
	struct kvm_io_device iodev;

	u32 nr_msis;
	u32 nr_eix;
	u32 nr_hw_eix;

	/*
	 * At any point in time, the register state is in
	 * one of the following places:
	 *
	 * 1) Hardware: IMSIC VS-file (vsfile_cpu >= 0)
	 * 2) Software: IMSIC SW-file (vsfile_cpu < 0)
	 */

	/* IMSIC VS-file */
	rwlock_t vsfile_lock;
	/* Writers hold both locks; scheduler-out only takes vsfile_hgei_lock. */
	raw_spinlock_t vsfile_hgei_lock;
	int vsfile_cpu;
	int vsfile_hgei;
	void __iomem *vsfile_va;
	phys_addr_t vsfile_pa;

	/* IMSIC SW-file */
	struct imsic_mrif *swfile;
	phys_addr_t swfile_pa;
	raw_spinlock_t swfile_extirq_lock;

	/* CPU hotplug uses this list to move notices off the outgoing hart. */
	struct kvm_vcpu *vcpu;
	struct list_head notice_node;
	struct imsic_mrif_notice notice;
};

static LIST_HEAD(imsic_notices);
static DEFINE_MUTEX(imsic_notice_lock);

#define imsic_vs_csr_read(__c)			\
({						\
	unsigned long __r;			\
	csr_write(CSR_VSISELECT, __c);		\
	__r = csr_read(CSR_VSIREG);		\
	__r;					\
})

static inline bool imsic_eix_ireg_is_valid(int ireg)
{
	return (ireg >= IMSIC_EIP0 && ireg <= IMSIC_EIP63) ||
	       (ireg >= IMSIC_EIE0 && ireg <= IMSIC_EIE63);
}

static unsigned long imsic_eix_read(int ireg)
{
	if (!imsic_eix_ireg_is_valid(ireg))
		return 0;
	return imsic_vs_csr_read(ireg);
}

#define imsic_vs_csr_swap(__c, __v)		\
({						\
	unsigned long __r;			\
	csr_write(CSR_VSISELECT, __c);		\
	__r = csr_swap(CSR_VSIREG, __v);	\
	__r;					\
})

static unsigned long imsic_eix_swap(int ireg, unsigned long val)
{
	if (!imsic_eix_ireg_is_valid(ireg))
		return 0;
	return imsic_vs_csr_swap(ireg, val);
}

#define imsic_vs_csr_write(__c, __v)		\
do {						\
	csr_write(CSR_VSISELECT, __c);		\
	csr_write(CSR_VSIREG, __v);		\
} while (0)

static void imsic_eix_write(int ireg, unsigned long val)
{
	if (imsic_eix_ireg_is_valid(ireg))
		imsic_vs_csr_write(ireg, val);
}

#define imsic_vs_csr_set(__c, __v)		\
do {						\
	csr_write(CSR_VSISELECT, __c);		\
	csr_set(CSR_VSIREG, __v);		\
} while (0)

static void imsic_eix_set(int ireg, unsigned long val)
{
	if (imsic_eix_ireg_is_valid(ireg))
		imsic_vs_csr_set(ireg, val);
}

static unsigned long imsic_mrif_atomic_rmw(struct imsic_mrif *mrif,
					   unsigned long *ptr,
					   unsigned long new_val,
					   unsigned long wr_mask)
{
	unsigned long old_val = 0, tmp = 0;

	new_val &= wr_mask;
	old_val = READ_ONCE(*ptr);
	do {
		tmp = (old_val & ~wr_mask) | new_val;
	} while (!try_cmpxchg(ptr, &old_val, tmp));

	return old_val;
}

static unsigned long imsic_mrif_atomic_or(struct imsic_mrif *mrif,
					  unsigned long *ptr,
					  unsigned long val)
{
	return atomic_long_fetch_or(val, (atomic_long_t *)ptr);
}

#define imsic_mrif_atomic_write(__mrif, __ptr, __new_val)	\
		imsic_mrif_atomic_rmw(__mrif, __ptr, __new_val, -1UL)
#define imsic_mrif_atomic_read(__mrif, __ptr)			\
		imsic_mrif_atomic_or(__mrif, __ptr, 0)

static u32 imsic_mrif_topei(struct imsic_mrif *mrif, u32 nr_eix, u32 nr_msis)
{
	struct imsic_mrif_eix *eix;
	u32 i, imin, imax, ei, max_msi;
	unsigned long eipend[BITS_PER_TYPE(u64) / BITS_PER_LONG];
	unsigned long eithreshold = imsic_mrif_atomic_read(mrif,
							&mrif->eithreshold);

	max_msi = (eithreshold && (eithreshold <= nr_msis)) ?
		   eithreshold : nr_msis;
	for (ei = 0; ei < nr_eix; ei++) {
		eix = &mrif->eix[ei];
		eipend[0] = imsic_mrif_atomic_read(mrif, &eix->eie[0]) &
			    imsic_mrif_atomic_read(mrif, &eix->eip[0]);
#ifdef CONFIG_32BIT
		eipend[1] = imsic_mrif_atomic_read(mrif, &eix->eie[1]) &
			    imsic_mrif_atomic_read(mrif, &eix->eip[1]);
		if (!eipend[0] && !eipend[1])
#else
		if (!eipend[0])
#endif
			continue;

		imin = ei * BITS_PER_TYPE(u64);
		imax = ((imin + BITS_PER_TYPE(u64)) < max_msi) ?
			imin + BITS_PER_TYPE(u64) : max_msi;
		for (i = (!imin) ? 1 : imin; i < imax; i++) {
			if (test_bit(i - imin, eipend))
				return (i << TOPEI_ID_SHIFT) | i;
		}
	}

	return 0;
}

static int imsic_mrif_isel_check(u32 nr_eix, unsigned long isel)
{
	u32 num = 0;

	switch (isel) {
	case IMSIC_EIDELIVERY:
	case IMSIC_EITHRESHOLD:
		break;
	case IMSIC_EIP0 ... IMSIC_EIP63:
		num = isel - IMSIC_EIP0;
		break;
	case IMSIC_EIE0 ... IMSIC_EIE63:
		num = isel - IMSIC_EIE0;
		break;
	default:
		return -ENOENT;
	}
#ifndef CONFIG_32BIT
	if (num & 0x1)
		return -EINVAL;
#endif
	if ((num / 2) >= nr_eix)
		return -EINVAL;

	return 0;
}

static int imsic_mrif_rmw(struct imsic_mrif *mrif, u32 nr_eix,
			  unsigned long isel, unsigned long *val,
			  unsigned long new_val, unsigned long wr_mask)
{
	bool pend;
	struct imsic_mrif_eix *eix;
	unsigned long *ei, num, old_val = 0;

	switch (isel) {
	case IMSIC_EIDELIVERY:
		old_val = imsic_mrif_atomic_rmw(mrif, &mrif->eidelivery,
						new_val, wr_mask & 0x1);
		break;
	case IMSIC_EITHRESHOLD:
		old_val = imsic_mrif_atomic_rmw(mrif, &mrif->eithreshold,
				new_val, wr_mask & (IMSIC_MAX_ID - 1));
		break;
	case IMSIC_EIP0 ... IMSIC_EIP63:
	case IMSIC_EIE0 ... IMSIC_EIE63:
		if (isel >= IMSIC_EIP0 && isel <= IMSIC_EIP63) {
			pend = true;
			num = isel - IMSIC_EIP0;
		} else {
			pend = false;
			num = isel - IMSIC_EIE0;
		}

		if ((num / 2) >= nr_eix)
			return -EINVAL;
		eix = &mrif->eix[num / 2];

#ifndef CONFIG_32BIT
		if (num & 0x1)
			return -EINVAL;
		ei = (pend) ? &eix->eip[0] : &eix->eie[0];
#else
		ei = (pend) ? &eix->eip[num & 0x1] : &eix->eie[num & 0x1];
#endif

		/* Bit0 of EIP0 or EIE0 is read-only */
		if (!num)
			wr_mask &= ~BIT(0);

		old_val = imsic_mrif_atomic_rmw(mrif, ei, new_val, wr_mask);
		break;
	default:
		return -ENOENT;
	}

	if (val)
		*val = old_val;

	return 0;
}

struct imsic_vsfile_read_data {
	int hgei;
	u32 nr_eix;
	bool clear;
	struct imsic_mrif *mrif;
};

static void imsic_vsfile_local_read(void *data)
{
	u32 i;
	struct imsic_mrif_eix *eix;
	struct imsic_vsfile_read_data *idata = data;
	struct imsic_mrif *mrif = idata->mrif;
	unsigned long new_hstatus, old_hstatus, old_vsiselect;

	old_vsiselect = csr_read(CSR_VSISELECT);
	old_hstatus = csr_read(CSR_HSTATUS);
	new_hstatus = old_hstatus & ~HSTATUS_VGEIN;
	new_hstatus |= ((unsigned long)idata->hgei) << HSTATUS_VGEIN_SHIFT;
	csr_write(CSR_HSTATUS, new_hstatus);

	/*
	 * We don't use imsic_mrif_atomic_xyz() functions to store
	 * values in MRIF because imsic_vsfile_read() is always called
	 * with pointer to temporary MRIF on stack.
	 */

	if (idata->clear) {
		mrif->eidelivery = imsic_vs_csr_swap(IMSIC_EIDELIVERY, 0);
		mrif->eithreshold = imsic_vs_csr_swap(IMSIC_EITHRESHOLD, 0);
		for (i = 0; i < idata->nr_eix; i++) {
			eix = &mrif->eix[i];
			eix->eip[0] = imsic_eix_swap(IMSIC_EIP0 + i * 2, 0);
			eix->eie[0] = imsic_eix_swap(IMSIC_EIE0 + i * 2, 0);
#ifdef CONFIG_32BIT
			eix->eip[1] = imsic_eix_swap(IMSIC_EIP0 + i * 2 + 1, 0);
			eix->eie[1] = imsic_eix_swap(IMSIC_EIE0 + i * 2 + 1, 0);
#endif
		}
	} else {
		mrif->eidelivery = imsic_vs_csr_read(IMSIC_EIDELIVERY);
		mrif->eithreshold = imsic_vs_csr_read(IMSIC_EITHRESHOLD);
		for (i = 0; i < idata->nr_eix; i++) {
			eix = &mrif->eix[i];
			eix->eip[0] = imsic_eix_read(IMSIC_EIP0 + i * 2);
			eix->eie[0] = imsic_eix_read(IMSIC_EIE0 + i * 2);
#ifdef CONFIG_32BIT
			eix->eip[1] = imsic_eix_read(IMSIC_EIP0 + i * 2 + 1);
			eix->eie[1] = imsic_eix_read(IMSIC_EIE0 + i * 2 + 1);
#endif
		}
	}

	csr_write(CSR_HSTATUS, old_hstatus);
	csr_write(CSR_VSISELECT, old_vsiselect);
}

static void imsic_vsfile_read(int vsfile_hgei, int vsfile_cpu, u32 nr_eix,
			      bool clear, struct imsic_mrif *mrif)
{
	struct imsic_vsfile_read_data idata;

	/* We can only read clear if we have a IMSIC VS-file */
	if (vsfile_cpu < 0 || vsfile_hgei <= 0)
		return;

	/* We can only read clear on local CPU */
	idata.hgei = vsfile_hgei;
	idata.nr_eix = nr_eix;
	idata.clear = clear;
	idata.mrif = mrif;
	on_each_cpu_mask(cpumask_of(vsfile_cpu),
			 imsic_vsfile_local_read, &idata, 1);
}

struct imsic_vsfile_rw_data {
	int hgei;
	int isel;
	bool write;
	unsigned long val;
};

static void imsic_vsfile_local_rw(void *data)
{
	struct imsic_vsfile_rw_data *idata = data;
	unsigned long new_hstatus, old_hstatus, old_vsiselect;

	old_vsiselect = csr_read(CSR_VSISELECT);
	old_hstatus = csr_read(CSR_HSTATUS);
	new_hstatus = old_hstatus & ~HSTATUS_VGEIN;
	new_hstatus |= ((unsigned long)idata->hgei) << HSTATUS_VGEIN_SHIFT;
	csr_write(CSR_HSTATUS, new_hstatus);

	switch (idata->isel) {
	case IMSIC_EIDELIVERY:
		if (idata->write)
			imsic_vs_csr_write(IMSIC_EIDELIVERY, idata->val);
		else
			idata->val = imsic_vs_csr_read(IMSIC_EIDELIVERY);
		break;
	case IMSIC_EITHRESHOLD:
		if (idata->write)
			imsic_vs_csr_write(IMSIC_EITHRESHOLD, idata->val);
		else
			idata->val = imsic_vs_csr_read(IMSIC_EITHRESHOLD);
		break;
	case IMSIC_EIP0 ... IMSIC_EIP63:
	case IMSIC_EIE0 ... IMSIC_EIE63:
#ifndef CONFIG_32BIT
		if (idata->isel & 0x1)
			break;
#endif
		if (idata->write)
			imsic_eix_write(idata->isel, idata->val);
		else
			idata->val = imsic_eix_read(idata->isel);
		break;
	default:
		break;
	}

	csr_write(CSR_HSTATUS, old_hstatus);
	csr_write(CSR_VSISELECT, old_vsiselect);
}

static int imsic_vsfile_rw(int vsfile_hgei, int vsfile_cpu, u32 nr_eix,
			   unsigned long isel, bool write,
			   unsigned long *val)
{
	int rc;
	struct imsic_vsfile_rw_data rdata;

	/* We can only access register if we have a IMSIC VS-file */
	if (vsfile_cpu < 0 || vsfile_hgei <= 0)
		return -EINVAL;

	/* Check IMSIC register iselect */
	rc = imsic_mrif_isel_check(nr_eix, isel);
	if (rc)
		return rc;

	/* We can only access register on local CPU */
	rdata.hgei = vsfile_hgei;
	rdata.isel = isel;
	rdata.write = write;
	rdata.val = (write) ? *val : 0;
	on_each_cpu_mask(cpumask_of(vsfile_cpu),
			 imsic_vsfile_local_rw, &rdata, 1);

	if (!write)
		*val = rdata.val;

	return 0;
}

static void imsic_vsfile_local_clear(int vsfile_hgei, u32 nr_eix)
{
	u32 i;
	unsigned long new_hstatus, old_hstatus, old_vsiselect;

	/* We can only zero-out if we have a IMSIC VS-file */
	if (vsfile_hgei <= 0)
		return;

	old_vsiselect = csr_read(CSR_VSISELECT);
	old_hstatus = csr_read(CSR_HSTATUS);
	new_hstatus = old_hstatus & ~HSTATUS_VGEIN;
	new_hstatus |= ((unsigned long)vsfile_hgei) << HSTATUS_VGEIN_SHIFT;
	csr_write(CSR_HSTATUS, new_hstatus);

	imsic_vs_csr_write(IMSIC_EIDELIVERY, 0);
	imsic_vs_csr_write(IMSIC_EITHRESHOLD, 0);
	for (i = 0; i < nr_eix; i++) {
		imsic_eix_write(IMSIC_EIP0 + i * 2, 0);
		imsic_eix_write(IMSIC_EIE0 + i * 2, 0);
#ifdef CONFIG_32BIT
		imsic_eix_write(IMSIC_EIP0 + i * 2 + 1, 0);
		imsic_eix_write(IMSIC_EIE0 + i * 2 + 1, 0);
#endif
	}

	csr_write(CSR_HSTATUS, old_hstatus);
	csr_write(CSR_VSISELECT, old_vsiselect);
}

static void imsic_vsfile_local_update(int vsfile_hgei, u32 nr_eix,
				      struct imsic_mrif *mrif)
{
	u32 i;
	struct imsic_mrif_eix *eix;
	unsigned long new_hstatus, old_hstatus, old_vsiselect;

	/* We can only update if we have a HW IMSIC context */
	if (vsfile_hgei <= 0)
		return;

	/*
	 * We don't use imsic_mrif_atomic_xyz() functions to read values
	 * from MRIF in this function because it is always called with
	 * pointer to temporary MRIF on stack.
	 */

	old_vsiselect = csr_read(CSR_VSISELECT);
	old_hstatus = csr_read(CSR_HSTATUS);
	new_hstatus = old_hstatus & ~HSTATUS_VGEIN;
	new_hstatus |= ((unsigned long)vsfile_hgei) << HSTATUS_VGEIN_SHIFT;
	csr_write(CSR_HSTATUS, new_hstatus);

	for (i = 0; i < nr_eix; i++) {
		eix = &mrif->eix[i];
		imsic_eix_set(IMSIC_EIP0 + i * 2, eix->eip[0]);
		imsic_eix_set(IMSIC_EIE0 + i * 2, eix->eie[0]);
#ifdef CONFIG_32BIT
		imsic_eix_set(IMSIC_EIP0 + i * 2 + 1, eix->eip[1]);
		imsic_eix_set(IMSIC_EIE0 + i * 2 + 1, eix->eie[1]);
#endif
	}
	imsic_vs_csr_write(IMSIC_EITHRESHOLD, mrif->eithreshold);
	imsic_vs_csr_write(IMSIC_EIDELIVERY, mrif->eidelivery);

	csr_write(CSR_HSTATUS, old_hstatus);
	csr_write(CSR_VSISELECT, old_vsiselect);
}

static void imsic_vsfile_set_hgei(struct imsic *imsic, int cpu, int hgei)
{
	unsigned long flags;

	/* Serialize the CPU/HGEI pair with scheduler-out's wakeup setup. */
	raw_spin_lock_irqsave(&imsic->vsfile_hgei_lock, flags);
	imsic->vsfile_cpu = cpu;
	imsic->vsfile_hgei = hgei;
	raw_spin_unlock_irqrestore(&imsic->vsfile_hgei_lock, flags);
}

static void imsic_vsfile_cleanup(struct imsic *imsic)
{
	int old_vsfile_hgei, old_vsfile_cpu;
	unsigned long flags;

	/*
	 * We don't use imsic_mrif_atomic_xyz() functions to clear the
	 * SW-file in this function because it is always called when the
	 * VCPU is being destroyed.
	 */

	write_lock_irqsave(&imsic->vsfile_lock, flags);
	old_vsfile_hgei = imsic->vsfile_hgei;
	old_vsfile_cpu = imsic->vsfile_cpu;
	imsic_vsfile_set_hgei(imsic, -1, -1);
	imsic->vsfile_va = NULL;
	imsic->vsfile_pa = 0;
	write_unlock_irqrestore(&imsic->vsfile_lock, flags);

	memset(imsic->swfile, 0, sizeof(*imsic->swfile));

	if (old_vsfile_cpu >= 0)
		kvm_riscv_aia_free_hgei(old_vsfile_cpu, old_vsfile_hgei);
}

static void imsic_swfile_extirq_update(struct kvm_vcpu *vcpu)
{
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;
	struct imsic_mrif *mrif = imsic->swfile;
	unsigned long flags;

	/*
	 * The critical section is necessary during external interrupt
	 * updates to avoid the risk of losing interrupts due to potential
	 * interruptions between reading topei and updating pending status.
	 */

	raw_spin_lock_irqsave(&imsic->swfile_extirq_lock, flags);

	if (imsic_mrif_atomic_read(mrif, &mrif->eidelivery) &&
	    imsic_mrif_topei(mrif, imsic->nr_eix, imsic->nr_msis))
		kvm_riscv_vcpu_set_interrupt(vcpu, IRQ_VS_EXT);
	else
		kvm_riscv_vcpu_unset_interrupt(vcpu, IRQ_VS_EXT);

	raw_spin_unlock_irqrestore(&imsic->swfile_extirq_lock, flags);
}

static void imsic_swfile_read(struct kvm_vcpu *vcpu, bool clear,
			      struct imsic_mrif *mrif)
{
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;

	/*
	 * We don't use imsic_mrif_atomic_xyz() functions to read and
	 * write SW-file and MRIF in this function because it is always
	 * called when VCPU is not using SW-file and the MRIF points to
	 * a temporary MRIF on stack.
	 */

	memcpy(mrif, imsic->swfile, sizeof(*mrif));
	if (clear) {
		memset(imsic->swfile, 0, sizeof(*imsic->swfile));
		kvm_riscv_vcpu_unset_interrupt(vcpu, IRQ_VS_EXT);
	}
}

static void imsic_swfile_update(struct kvm_vcpu *vcpu,
				struct imsic_mrif *mrif)
{
	u32 i;
	struct imsic_mrif_eix *seix, *eix;
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;
	struct imsic_mrif *smrif = imsic->swfile;

	imsic_mrif_atomic_write(smrif, &smrif->eidelivery, mrif->eidelivery);
	imsic_mrif_atomic_write(smrif, &smrif->eithreshold, mrif->eithreshold);
	for (i = 0; i < imsic->nr_eix; i++) {
		seix = &smrif->eix[i];
		eix = &mrif->eix[i];
		imsic_mrif_atomic_or(smrif, &seix->eip[0], eix->eip[0]);
		imsic_mrif_atomic_or(smrif, &seix->eie[0], eix->eie[0]);
#ifdef CONFIG_32BIT
		imsic_mrif_atomic_or(smrif, &seix->eip[1], eix->eip[1]);
		imsic_mrif_atomic_or(smrif, &seix->eie[1], eix->eie[1]);
#endif
	}

	imsic_swfile_extirq_update(vcpu);
}

bool kvm_riscv_vcpu_aia_imsic_has_interrupt(struct kvm_vcpu *vcpu)
{
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;
	unsigned long flags;
	bool ret = false;

	if (!imsic)
		return false;

	/*
	 * The IMSIC SW-file directly injects interrupt via hvip so
	 * only check for interrupt when IMSIC VS-file is being used.
	 */

	read_lock_irqsave(&imsic->vsfile_lock, flags);
	if (imsic->vsfile_cpu > -1) {
		/*
		 * This function is typically called from kvm_vcpu_block() via
		 * kvm_arch_vcpu_runnable() upon WFI trap. The kvm_vcpu_block()
		 * can be preempted and the blocking VCPU might resume on a
		 * different CPU. This means it is possible that current CPU
		 * does not match the imsic->vsfile_cpu hence this function
		 * must check imsic->vsfile_cpu before accessing HGEIP CSR.
		 */
		if (imsic->vsfile_cpu != vcpu->cpu)
			ret = true;
		else
			ret = !!(csr_read(CSR_HGEIP) & BIT(imsic->vsfile_hgei));
	}
	read_unlock_irqrestore(&imsic->vsfile_lock, flags);

	return ret;
}

void kvm_riscv_vcpu_aia_imsic_load(struct kvm_vcpu *vcpu, int cpu)
{
	/*
	 * No need to explicitly clear HGEIE CSR bits because the
	 * hgei interrupt handler (aka hgei_interrupt()) will always
	 * clear it for us.
	 */
}

void kvm_riscv_vcpu_aia_imsic_put(struct kvm_vcpu *vcpu)
{
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;
	unsigned long flags;

	if (!imsic)
		return;

	if (!kvm_vcpu_is_blocking(vcpu))
		return;

	raw_spin_lock_irqsave(&imsic->vsfile_hgei_lock, flags);
	if (imsic->vsfile_cpu > -1)
		csr_set(CSR_HGEIE, BIT(imsic->vsfile_hgei));
	raw_spin_unlock_irqrestore(&imsic->vsfile_hgei_lock, flags);
}

static int imsic_irqfd_disable_forward(struct kvm_kernel_irqfd *irqfd)
{
	int ret;

	lockdep_assert_held(&irqfd->kvm->irqfds.lock);

	if (!irqfd->irq_bypass_vcpu)
		return 0;

	ret = irq_set_vcpu_affinity(irqfd->producer->irq, NULL);
	if (ret)
		return ret;

	irqfd->kvm->arch.aia.nr_forwarded_irqs--;
	list_del_init(&irqfd->vcpu_list);
	irqfd->irq_bypass_vcpu = NULL;
	return 0;
}

/*
 * A connected irqfd which isn't forwarded waits on aia->deferred_irqs, linked
 * through vcpu_list like a forwarded one, when its route names a vCPU without
 * an interrupt file. Publishing a file queues aia->reforward_work, which
 * forwards it again. An irqfd whose producer failed to switch to the guest
 * message, marked by irq_bypass_data, isn't retried until it reconnects.
 */
static void imsic_irqfd_defer(struct kvm_kernel_irqfd *irqfd)
{
	struct kvm_aia *aia = &irqfd->kvm->arch.aia;

	lockdep_assert_held(&irqfd->kvm->irqfds.lock);

	if (!aia->ir_vm || !irqfd->producer || irqfd->irq_bypass_vcpu ||
	    irqfd->irq_bypass_data ||
	    !irqfd->producer->activate || !irqfd->producer->restore)
		return;

	if (list_empty(&irqfd->vcpu_list))
		list_add_tail(&irqfd->vcpu_list, &aia->deferred_irqs);
}

static void imsic_irqfd_undefer(struct kvm_kernel_irqfd *irqfd)
{
	lockdep_assert_held(&irqfd->kvm->irqfds.lock);

	if (!irqfd->irq_bypass_vcpu)
		list_del_init(&irqfd->vcpu_list);
}

/*
 * Called when the producer disconnects. The producer is stopped, so return
 * the endpoint to host delivery first, then drop the IOMMU forwarding.
 */
int kvm_riscv_irqfd_disconnect(struct kvm_kernel_irqfd *irqfd)
{
	struct kvm *kvm = irqfd->kvm;
	bool forwarded;
	int ret;

	scoped_guard(spinlock_irq, &kvm->irqfds.lock)
		forwarded = irqfd->irq_bypass_vcpu;

	if (forwarded)
		irq_bypass_producer_deactivate(irqfd->producer);

	guard(spinlock_irq)(&kvm->irqfds.lock);
	ret = imsic_irqfd_disable_forward(irqfd);
	if (ret) {
		/*
		 * The producer or the consumer is going away even if revocation
		 * failed, so the irqfd may lose its producer or be freed, and it
		 * can't stay listed. Unlink it, but retain the count of
		 * outstanding hardware users so target updates still reach the
		 * table. The caller marks the VM bugged.
		 */
		irqfd->irq_bypass_vcpu = NULL;
	}

	/*
	 * Nor can it wait for re-forwarding. Drop the producer under the same
	 * lock, so a route change can't defer the irqfd again.
	 */
	list_del_init(&irqfd->vcpu_list);
	irqfd->producer = NULL;
	/* Its IOMMU may have prevented another producer from using an MRIF. */
	if (!ret && forwarded && !list_empty(&kvm->arch.aia.deferred_irqs))
		schedule_work(&kvm->arch.aia.reforward_work);
	return ret;
}

/*
 * Return an irqfd to host delivery and let it be forwarded again once its
 * route names a vCPU with an interrupt file.
 */
int kvm_riscv_irqfd_unforward(struct kvm_kernel_irqfd *irqfd)
{
	int ret;

	lockdep_assert_held(&irqfd->kvm->irqfds.lock);

	if (irqfd->irq_bypass_vcpu) {
		/* Callers cannot sleep, so restore host delivery without stopping the producer. */
		irq_bypass_producer_restore(irqfd->producer);
		ret = imsic_irqfd_disable_forward(irqfd);
		if (ret)
			return ret;
	}

	imsic_irqfd_defer(irqfd);
	return 0;
}

/* Publish the software target after any live VM-wide table has been updated. */
static int imsic_target_update(struct kvm *kvm, struct riscv_iommu_ir_target *target,
			       const struct riscv_iommu_ir_target *new)
{
	struct kvm_aia *aia = &kvm->arch.aia;
	bool retry = target->type != new->type;
	int ret;

	lockdep_assert_held(&kvm->irqfds.lock);
	if (aia->nr_forwarded_irqs) {
		ret = riscv_iommu_ir_update_vm_target(aia->ir_vm, new);
		if (ret)
			return ret;
	}
	*target = *new;
	if (retry && !list_empty(&aia->deferred_irqs))
		schedule_work(&aia->reforward_work);
	return 0;
}

static int imsic_vcpu_unforward(struct kvm_vcpu *vcpu)
{
	struct kvm *kvm = vcpu->kvm;
	struct riscv_iommu_ir_target *target = &kvm->arch.aia.targets[vcpu->vcpu_idx];
	struct riscv_iommu_ir_target invalid = {
		.gpa = target->gpa,
		.type = RISCV_IOMMU_IR_TARGET_INVALID,
	};
	struct kvm_kernel_irqfd *irqfd, *tmp;
	int ret;

	lockdep_assert_held(&kvm->irqfds.lock);

	list_for_each_entry_safe(irqfd, tmp, &kvm->arch.aia.forwarded_irqs, vcpu_list) {
		if (irqfd->irq_bypass_vcpu != vcpu)
			continue;

		ret = kvm_riscv_irqfd_unforward(irqfd);
		if (ret)
			return ret;
	}

	/* Other vCPUs' forwarded IRQs keep the table live, so clear the entry. */
	return imsic_target_update(kvm, target, &invalid);
}

static struct riscv_iommu_ir_target imsic_mrif_target(struct imsic *imsic,
						      const struct imsic_mrif_notice *notice)
{
	return (struct riscv_iommu_ir_target){
		.gpa = imsic->vcpu->arch.aia_context.imsic_addr,
		.type = RISCV_IOMMU_IR_TARGET_MRIF,
		.mrif_hpa = imsic->swfile_pa,
		.notice_hpa = notice->addr,
		.notice_id = notice->id,
	};
}

static void imsic_check_notice(struct kvm_vcpu *vcpu)
{
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;

	guard(read_lock_irqsave)(&imsic->vsfile_lock);
	if (imsic->vsfile_cpu < 0) {
		/* Observe the pending bits written before the IOMMU sent this MSI. */
		dma_rmb();
		imsic_swfile_extirq_update(vcpu);
	}
}

static irqreturn_t imsic_notice_handler(int irq, void *data)
{
	imsic_check_notice(data);
	return IRQ_HANDLED;
}

static int imsic_request_notice(struct kvm_vcpu *vcpu, struct imsic_mrif_notice *notice)
{
	struct imsic_mrif_notice new;
	int ret;

	ret = imsic_alloc_mrif_notice(&new);
	if (ret)
		return ret;
	ret = request_irq(new.irq, imsic_notice_handler, IRQF_NOBALANCING | IRQF_NO_THREAD,
			  "kvm-mrif-notice", vcpu);
	if (ret) {
		imsic_free_mrif_notice(&new);
		return ret;
	}
	*notice = new;
	return 0;
}

static void imsic_put_notice(struct kvm_vcpu *vcpu, const struct imsic_mrif_notice *notice)
{
	free_irq(notice->irq, vcpu);
	imsic_free_mrif_notice(notice);
}

/* The caller serializes target changes with publication of the VS-file. */
static int imsic_publish_mrif(struct kvm_vcpu *vcpu)
{
	struct kvm *kvm = vcpu->kvm;
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;
	struct riscv_iommu_ir_target target;

	lockdep_assert_held(&kvm->irqfds.lock);
	if (!imsic->notice.irq)
		return -EOPNOTSUPP;

	target = imsic_mrif_target(imsic, &imsic->notice);
	return imsic_target_update(kvm, &kvm->arch.aia.targets[vcpu->vcpu_idx], &target);
}

void kvm_riscv_aia_free_notices(struct kvm *kvm)
{
	struct kvm_vcpu *vcpu;
	unsigned long idx;

	if (!kvm_riscv_aia_initialized(kvm))
		return;

	guard(cpus_read_lock)();
	guard(mutex)(&imsic_notice_lock);
	kvm_for_each_vcpu(idx, vcpu, kvm) {
		struct imsic *imsic = vcpu->arch.aia_context.imsic_state;
		struct riscv_iommu_ir_target *target = &kvm->arch.aia.targets[vcpu->vcpu_idx];
		struct imsic_mrif_notice notice;

		if (!imsic->notice.irq)
			continue;
		scoped_guard(spinlock_irqsave, &kvm->irqfds.lock) {
			notice = imsic->notice;
			imsic->notice.irq = 0;
			/* A failed irqfd revocation may have left the table in use. */
			if (target->type == RISCV_IOMMU_IR_TARGET_MRIF) {
				struct riscv_iommu_ir_target invalid = {
					.type = RISCV_IOMMU_IR_TARGET_INVALID,
					.gpa = target->gpa,
				};

				WARN_ON_ONCE(imsic_target_update(kvm, target, &invalid));
			}
		}
		list_del(&imsic->notice_node);
		imsic_put_notice(vcpu, &notice);
	}
}

int kvm_riscv_aia_notice_offline(unsigned int cpu)
{
	struct imsic *imsic;

	guard(mutex)(&imsic_notice_lock);
	list_for_each_entry(imsic, &imsic_notices, notice_node) {
		struct kvm_vcpu *vcpu = imsic->vcpu;
		struct kvm *kvm = vcpu->kvm;
		struct riscv_iommu_ir_target *target = &kvm->arch.aia.targets[vcpu->vcpu_idx];
		struct imsic_mrif_notice replacement;
		int ret;

		if (imsic->notice.cpu != cpu)
			continue;
		ret = imsic_request_notice(vcpu, &replacement);
		if (ret)
			return ret;

		scoped_guard(spinlock_irqsave, &kvm->irqfds.lock) {
			if (target->type == RISCV_IOMMU_IR_TARGET_MRIF) {
				struct riscv_iommu_ir_target new;

				/* The MRIF page stays put; only the notice word changes. */
				new = imsic_mrif_target(imsic, &replacement);
				ret = imsic_target_update(kvm, target, &new);
			}
			if (!ret)
				swap(imsic->notice, replacement);
		}
		/* The IOMMU rejects a target before changing the live entry. */
		imsic_put_notice(vcpu, &replacement);
		if (ret)
			return ret;
		imsic_check_notice(vcpu);
	}
	return 0;
}

void kvm_riscv_vcpu_aia_imsic_release(struct kvm_vcpu *vcpu, int expected_cpu)
{
	struct imsic_mrif tmrif;
	struct kvm *kvm = vcpu->kvm;
	int old_vsfile_hgei, old_vsfile_cpu;
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;
	int ret;

	if (!imsic)
		return;

	scoped_guard(spinlock_irqsave, &kvm->irqfds.lock) {
		old_vsfile_hgei = imsic->vsfile_hgei;
		old_vsfile_cpu = imsic->vsfile_cpu;
		if (old_vsfile_cpu < 0 || (expected_cpu >= 0 && old_vsfile_cpu != expected_cpu))
			return;

		ret = imsic_publish_mrif(vcpu);
		if (ret == -EOPNOTSUPP)
			ret = imsic_vcpu_unforward(vcpu);
		if (KVM_BUG(ret, kvm, "Failed to release vCPU interrupt target: %d\n", ret))
			return;

		write_lock(&imsic->vsfile_lock);
		imsic_vsfile_set_hgei(imsic, -1, -1);
		imsic->vsfile_va = NULL;
		imsic->vsfile_pa = 0;
		write_unlock(&imsic->vsfile_lock);
	}

	/* Purge the G-stage mapping */
	kvm_riscv_mmu_iounmap(vcpu->kvm, vcpu->arch.aia_context.imsic_addr,
			      IMSIC_MMIO_PAGE_SZ);

	/*
	 * At this point, all interrupt producers have been re-directed
	 * to somewhere else so we move register state from the old IMSIC
	 * VS-file to the IMSIC SW-file.
	 */

	/*
	 * The remote CPU may be injecting an interrupt and waiting for
	 * vsfile_lock, so do not hold it across the synchronous IPI.
	 */
	memset(&tmrif, 0, sizeof(tmrif));
	imsic_vsfile_read(old_vsfile_hgei, old_vsfile_cpu, imsic->nr_hw_eix,
			  true, &tmrif);

	/* Update register state in IMSIC SW-file */
	imsic_swfile_update(vcpu, &tmrif);

	/* Free-up old IMSIC VS-file */
	kvm_riscv_aia_free_hgei(old_vsfile_cpu, old_vsfile_hgei);
}

static int imsic_vsfile_target_replace(struct kvm_vcpu *vcpu, phys_addr_t vsfile_pa)
{
	struct kvm *kvm = vcpu->kvm;
	struct riscv_iommu_ir_target *target = &kvm->arch.aia.targets[vcpu->vcpu_idx];
	struct riscv_iommu_ir_target new = {
		.gpa = target->gpa,
		.type = RISCV_IOMMU_IR_TARGET_IMSIC,
		.hpa = vsfile_pa,
	};

	return imsic_target_update(kvm, target, &new);
}

/* Does the vCPU have an interrupt file the IOMMU can deliver to? */
static bool imsic_target_published(struct kvm *kvm, struct kvm_vcpu *vcpu)
{
	return kvm->arch.aia.targets[vcpu->vcpu_idx].type != RISCV_IOMMU_IR_TARGET_INVALID;
}

static struct kvm_vcpu *imsic_irqfd_route_vcpu(struct kvm *kvm,
					       struct kvm_kernel_irq_routing_entry *irq_entry)
{
	struct kvm_vcpu *vcpu;
	unsigned long index;
	gpa_t target;

	target = ((gpa_t)irq_entry->msi.address_hi << 32) | irq_entry->msi.address_lo;
	if (target & (IMSIC_MMIO_PAGE_SZ - 1))
		return NULL;

	kvm_for_each_vcpu(index, vcpu, kvm) {
		if (target == vcpu->arch.aia_context.imsic_addr)
			return vcpu;
	}

	return NULL;
}

/*
 * The bypass manager pins the connection while this sleeps. A route may
 * change meanwhile; forwarding looks up the current target again under
 * irqfds.lock. The allocated identity belongs to the vIMSIC until teardown.
 */
static void imsic_prepare_notice(struct kvm_kernel_irqfd *irqfd)
{
	struct kvm *kvm = irqfd->kvm;
	struct imsic_mrif_notice notice;
	struct kvm_vcpu *vcpu;
	struct imsic *imsic;

	if (!kvm_riscv_aia_initialized(kvm) || !kvm->arch.aia.ir_vm ||
	    !irqfd->producer->activate || !irqfd->producer->restore ||
	    !riscv_iommu_irq_supports_mrif(irqfd->producer->irq))
		return;

	guard(cpus_read_lock)();
	guard(mutex)(&imsic_notice_lock);
	scoped_guard(spinlock_irqsave, &kvm->irqfds.lock) {
		if (irqfd->irq_entry.type != KVM_IRQ_ROUTING_MSI)
			return;
		vcpu = imsic_irqfd_route_vcpu(kvm, &irqfd->irq_entry);
		if (!vcpu)
			return;
		imsic = vcpu->arch.aia_context.imsic_state;
		if (imsic->notice.irq)
			return;
	}
	if (imsic_request_notice(vcpu, &notice))
		return;

	list_add(&imsic->notice_node, &imsic_notices);
	guard(spinlock_irqsave)(&kvm->irqfds.lock);
	imsic->notice = notice;
}

/*
 * Enable IOMMU forwarding for an irqfd's current route. The endpoint message
 * is switched separately by the producer, which may sleep, so record the
 * vCPU now: VS-file release and migration must reach this table while the
 * producer is being activated.
 */
static int imsic_irqfd_forward(struct kvm_kernel_irqfd *irqfd)
{
	struct kvm_kernel_irq_routing_entry *irq_entry = &irqfd->irq_entry;
	struct kvm *kvm = irqfd->kvm;
	struct kvm_aia *aia = &kvm->arch.aia;
	struct riscv_iommu_ir_vcpu_info vcpu_info = {
		.cmd = RISCV_IOMMU_IR_FORWARD,
		.vm = aia->ir_vm,
	};
	struct kvm_vcpu *vcpu;
	int ret;

	lockdep_assert_held(&kvm->irqfds.lock);

	if (irq_entry->type != KVM_IRQ_ROUTING_MSI) {
		ret = -EOPNOTSUPP;
		goto undefer;
	}

	/*
	 * The producer must own the endpoint message: it programs the message
	 * the VMM prepared for the guest and restores the host message later.
	 */
	if (!aia->ir_vm ||
	    !irqfd->producer->activate || !irqfd->producer->restore) {
		ret = -EOPNOTSUPP;
		goto undefer;
	}

	/* Leave guest messages that name no vIMSIC to software injection. */
	vcpu = imsic_irqfd_route_vcpu(kvm, irq_entry);
	if (!vcpu) {
		ret = -EOPNOTSUPP;
		goto undefer;
	}

	/* Try the MRIF before leaving a vCPU without a VS-file on host delivery. */
	if (!imsic_target_published(kvm, vcpu)) {
		ret = -EOPNOTSUPP;
		if (riscv_iommu_irq_supports_mrif(irqfd->producer->irq))
			ret = imsic_publish_mrif(vcpu);
		if (ret == -EOPNOTSUPP)
			goto defer;
		if (ret)
			goto undefer;
	}

	ret = irq_set_vcpu_affinity(irqfd->producer->irq, &vcpu_info);
	/* A flat-only producer can retry once the table no longer needs MRIF. */
	if (ret == -EOPNOTSUPP)
		goto defer;
	/* An IRQ not remapped by the RISC-V IOMMU has no forwarding to offer. */
	if (ret == -ENOSYS)
		ret = -EOPNOTSUPP;
	if (ret)
		goto undefer;

	if (!irqfd->irq_bypass_vcpu) {
		aia->nr_forwarded_irqs++;
		/* Moves it off aia->deferred_irqs if it was waiting there. */
		list_move_tail(&irqfd->vcpu_list, &aia->forwarded_irqs);
	}
	irqfd->irq_bypass_vcpu = vcpu;
	return 0;

defer:
	imsic_irqfd_defer(irqfd);
	return ret;
undefer:
	imsic_irqfd_undefer(irqfd);
	return ret;
}

/*
 * Called when a producer connects, with the producer stopped so its vector is
 * physically masked throughout.
 */
int kvm_riscv_irqfd_forward(struct kvm_kernel_irqfd *irqfd)
{
	struct kvm *kvm = irqfd->kvm;
	struct kvm_vcpu *vcpu;
	int ret;

	imsic_prepare_notice(irqfd);
	scoped_guard(spinlock_irq, &kvm->irqfds.lock) {
		ret = imsic_irqfd_forward(irqfd);
		if (ret)
			return ret;
		vcpu = irqfd->irq_bypass_vcpu;
	}

	ret = irq_bypass_producer_activate(irqfd->producer);

	guard(spinlock_irq)(&kvm->irqfds.lock);

	/*
	 * A VS-file release or route change may have unforwarded meanwhile, and
	 * deferred it to be forwarded again.
	 */
	if (!ret && irqfd->irq_bypass_vcpu == vcpu)
		return 0;

	/* The producer can't switch to the guest message, so don't retry. */
	if (ret) {
		irqfd->irq_bypass_data = irqfd->producer;
		imsic_irqfd_undefer(irqfd);
	}

	irq_bypass_producer_restore(irqfd->producer);
	ret = imsic_irqfd_disable_forward(irqfd);

	/* Without a prepared endpoint message the IRQ stays on host delivery. */
	return ret ?: -EOPNOTSUPP;
}

void kvm_arch_update_irqfd_routing(struct kvm_kernel_irqfd *irqfd,
				   struct kvm_kernel_irq_routing_entry *old,
				   struct kvm_kernel_irq_routing_entry *new)
{
	struct kvm *kvm = irqfd->kvm;
	int ret;

	if (old->type == KVM_IRQ_ROUTING_MSI &&
	    new->type == KVM_IRQ_ROUTING_MSI &&
	    !memcmp(&old->msi, &new->msi, sizeof(new->msi)))
		return;

	/*
	 * Re-forwarding requires stopping the producer, which cannot be done
	 * here, so leave it to aia->reforward_work. VMMs which reconnect the
	 * producer around guest MSI-X mask and route updates forward it then.
	 */
	ret = kvm_riscv_irqfd_unforward(irqfd);
	if (KVM_BUG(ret, kvm, "Failed to redirect IRQ to host delivery: %d\n", ret))
		return;

	/* vcpu_list is only initialized while connected. */
	if (irqfd->producer && !list_empty(&irqfd->vcpu_list))
		schedule_work(&kvm->arch.aia.reforward_work);
}

/*
 * Forward deferred irqfds whose vCPUs now have interrupt files. Each one is
 * forwarded through the IRQ bypass manager, which stops its producer, so
 * irqfds.lock can't be held then, and the irqfd may be shut down and freed
 * meanwhile. The manager only uses the consumer while it's still registered
 * for the eventfd, and shutdown unregisters it before freeing the irqfd.
 */
void kvm_riscv_aia_reforward_work(struct work_struct *work)
{
	struct kvm_aia *aia = container_of(work, struct kvm_aia, reforward_work);
	struct kvm *kvm = container_of(aia, struct kvm, arch.aia);
	struct irq_bypass_consumer *consumer;
	struct kvm_kernel_irqfd *irqfd;
	struct eventfd_ctx *eventfd;
	struct kvm_vcpu *vcpu;
	LIST_HEAD(pending);

	/*
	 * Take this pass's irqfds off the list, so ones which stay deferred,
	 * or are deferred again meanwhile, wait for the next publication.
	 * Shutdown and forwarding unlink them from @pending under the lock.
	 */
	spin_lock_irq(&kvm->irqfds.lock);
	list_splice_init(&aia->deferred_irqs, &pending);

	while ((irqfd = list_first_entry_or_null(&pending, struct kvm_kernel_irqfd,
						 vcpu_list))) {
		list_move_tail(&irqfd->vcpu_list, &aia->deferred_irqs);

		vcpu = NULL;
		if (irqfd->irq_entry.type == KVM_IRQ_ROUTING_MSI)
			vcpu = imsic_irqfd_route_vcpu(kvm, &irqfd->irq_entry);
		if (!vcpu) {
			/* Its next route change defers it again, if need be. */
			list_del_init(&irqfd->vcpu_list);
			continue;
		}
		if (!imsic_target_published(kvm, vcpu) &&
		    !riscv_iommu_irq_supports_mrif(irqfd->producer->irq))
			continue;

		consumer = &irqfd->consumer;
		eventfd = irqfd->eventfd;
		spin_unlock_irq(&kvm->irqfds.lock);

		irq_bypass_reconfigure_consumer(consumer, eventfd);

		spin_lock_irq(&kvm->irqfds.lock);
	}
	spin_unlock_irq(&kvm->irqfds.lock);
}

int kvm_riscv_vcpu_aia_imsic_update(struct kvm_vcpu *vcpu)
{
	phys_addr_t new_vsfile_pa, old_vsfile_pa;
	struct imsic_mrif tmrif;
	void __iomem *new_vsfile_va;
	struct kvm *kvm = vcpu->kvm;
	struct kvm_run *run = vcpu->run;
	struct kvm_vcpu_aia *vaia = &vcpu->arch.aia_context;
	struct imsic *imsic = vaia->imsic_state;
	int ret = 0, new_vsfile_hgei = -1, old_vsfile_hgei, old_vsfile_cpu;

	/* Do nothing for emulation mode */
	if (kvm->arch.aia.mode == KVM_DEV_RISCV_AIA_MODE_EMUL)
		return 1;

	/* IMSIC vCPU state may not be initialized yet */
	if (!imsic)
		return 1;

	scoped_guard(read_lock_irqsave, &imsic->vsfile_lock) {
		old_vsfile_hgei = imsic->vsfile_hgei;
		old_vsfile_cpu = imsic->vsfile_cpu;
		old_vsfile_pa = imsic->vsfile_pa;
	}

	/* Do nothing if we are continuing on same CPU */
	if (old_vsfile_cpu == vcpu->cpu)
		return 1;

	/* Allocate new IMSIC VS-file */
	ret = kvm_riscv_aia_alloc_hgei(vcpu->cpu, vcpu,
				       &new_vsfile_va, &new_vsfile_pa);
	if (ret <= 0) {
		/* For HW acceleration mode, we can't continue */
		if (kvm->arch.aia.mode == KVM_DEV_RISCV_AIA_MODE_HWACCEL) {
			run->fail_entry.hardware_entry_failure_reason =
								KVM_EXIT_FAIL_ENTRY_NO_VSFILE;
			run->fail_entry.cpu = vcpu->cpu;
			run->exit_reason = KVM_EXIT_FAIL_ENTRY;
			return 0;
		}

		/* Release old IMSIC VS-file */
		if (old_vsfile_cpu >= 0)
			kvm_riscv_vcpu_aia_imsic_release(vcpu, old_vsfile_cpu);

		/* For automatic mode, we continue */
		goto done;
	}
	new_vsfile_hgei = ret;

	/*
	 * At this point, all interrupt producers are still using
	 * to the old IMSIC VS-file so we first move all interrupt
	 * producers to the new IMSIC VS-file.
	 */

	/* Ensure HGEIE CSR bit is zero before using the new IMSIC VS-file */
	csr_clear(CSR_HGEIE, BIT(new_vsfile_hgei));

	/* Zero-out new IMSIC VS-file */
	imsic_vsfile_local_clear(new_vsfile_hgei, imsic->nr_hw_eix);

	/* Update G-stage mapping for the new IMSIC VS-file */
	ret = kvm_riscv_mmu_ioremap(kvm, vcpu->arch.aia_context.imsic_addr,
				    new_vsfile_pa, IMSIC_MMIO_PAGE_SZ,
				    true, true);
	if (ret)
		goto fail_free_vsfile_hgei;

	/* Keep target replacement and VS-file publication together. */
	scoped_guard(spinlock_irqsave, &kvm->irqfds.lock) {
		old_vsfile_cpu = imsic->vsfile_cpu;
		old_vsfile_hgei = imsic->vsfile_hgei;
		old_vsfile_pa = imsic->vsfile_pa;
		ret = imsic_vsfile_target_replace(vcpu, new_vsfile_pa);
		if (!ret) {
			write_lock(&imsic->vsfile_lock);
			imsic_vsfile_set_hgei(imsic, vcpu->cpu, new_vsfile_hgei);
			imsic->vsfile_va = new_vsfile_va;
			imsic->vsfile_pa = new_vsfile_pa;
			write_unlock(&imsic->vsfile_lock);
		}
	}
	if (ret)
		goto fail_restore_gstage;

	/*
	 * At this point, all interrupt producers have been moved
	 * to the new IMSIC VS-file so we move register state from
	 * the old IMSIC VS/SW-file to the new IMSIC VS-file.
	 */

	memset(&tmrif, 0, sizeof(tmrif));
	if (old_vsfile_cpu >= 0) {
		/* The synchronous IPI must run without vsfile_lock held. */
		imsic_vsfile_read(old_vsfile_hgei, old_vsfile_cpu,
				  imsic->nr_hw_eix, true, &tmrif);

		/* Free-up old IMSIC VS-file */
		kvm_riscv_aia_free_hgei(old_vsfile_cpu, old_vsfile_hgei);
	} else {
		/* Read and clear register state from IMSIC SW-file */
		imsic_swfile_read(vcpu, true, &tmrif);
	}

	/* Restore register state in the new IMSIC VS-file */
	imsic_vsfile_local_update(new_vsfile_hgei, imsic->nr_hw_eix, &tmrif);

done:
	/* Set VCPU HSTATUS.VGEIN to new IMSIC VS-file */
	vcpu->arch.guest_context.hstatus &= ~HSTATUS_VGEIN;
	if (new_vsfile_hgei > 0)
		vcpu->arch.guest_context.hstatus |=
			((unsigned long)new_vsfile_hgei) << HSTATUS_VGEIN_SHIFT;

	/* Continue run-loop */
	return 1;

fail_restore_gstage:
	/* The vCPU still uses its old interrupt file; don't map the one being freed. */
	if (old_vsfile_cpu < 0 ||
	    kvm_riscv_mmu_ioremap(kvm, vcpu->arch.aia_context.imsic_addr, old_vsfile_pa,
				  IMSIC_MMIO_PAGE_SZ, true, true))
		kvm_riscv_mmu_iounmap(kvm, vcpu->arch.aia_context.imsic_addr,
				      IMSIC_MMIO_PAGE_SZ);
fail_free_vsfile_hgei:
	kvm_riscv_aia_free_hgei(vcpu->cpu, new_vsfile_hgei);
	return ret;
}

int kvm_riscv_vcpu_aia_imsic_rmw(struct kvm_vcpu *vcpu, unsigned long isel,
				 unsigned long *val, unsigned long new_val,
				 unsigned long wr_mask)
{
	u32 topei;
	struct imsic_mrif_eix *eix;
	int r, rc = KVM_INSN_CONTINUE_NEXT_SEPC;
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;

	/* If IMSIC vCPU state not initialized then forward to user space */
	if (!imsic)
		return KVM_INSN_EXIT_TO_USER_SPACE;

	if (isel == KVM_RISCV_AIA_IMSIC_TOPEI) {
		/* Read pending and enabled interrupt with highest priority */
		topei = imsic_mrif_topei(imsic->swfile, imsic->nr_eix,
					 imsic->nr_msis);
		if (val)
			*val = topei;

		/* Writes ignore value and clear top pending interrupt */
		if (topei && wr_mask) {
			topei >>= TOPEI_ID_SHIFT;
			if (topei) {
				eix = &imsic->swfile->eix[topei /
							  BITS_PER_TYPE(u64)];
				clear_bit(topei & (BITS_PER_TYPE(u64) - 1),
					  eix->eip);
			}
		}
	} else {
		r = imsic_mrif_rmw(imsic->swfile, imsic->nr_eix, isel,
				   val, new_val, wr_mask);
		/* Forward unknown IMSIC register to user-space */
		if (r)
			rc = (r == -ENOENT) ? 0 : KVM_INSN_ILLEGAL_TRAP;
	}

	if (wr_mask)
		imsic_swfile_extirq_update(vcpu);

	return rc;
}

int kvm_riscv_aia_imsic_rw_attr(struct kvm *kvm, unsigned long type,
				bool write, unsigned long *val)
{
	u32 isel, vcpu_id;
	unsigned long flags;
	struct imsic *imsic;
	struct kvm_vcpu *vcpu;
	int rc, vsfile_hgei, vsfile_cpu;

	if (!kvm_riscv_aia_initialized(kvm))
		return -ENODEV;

	vcpu_id = KVM_DEV_RISCV_AIA_IMSIC_GET_VCPU(type);
	vcpu = kvm_get_vcpu_by_id(kvm, vcpu_id);
	if (!vcpu)
		return -ENODEV;

	if (mutex_lock_killable(&vcpu->mutex))
		return -EINTR;

	imsic = vcpu->arch.aia_context.imsic_state;
	if (!imsic) {
		rc = -ENODEV;
		goto out_unlock;
	}
	isel = KVM_DEV_RISCV_AIA_IMSIC_GET_ISEL(type);

	read_lock_irqsave(&imsic->vsfile_lock, flags);

	rc = 0;
	vsfile_hgei = imsic->vsfile_hgei;
	vsfile_cpu = imsic->vsfile_cpu;
	if (vsfile_cpu < 0) {
		if (write) {
			rc = imsic_mrif_rmw(imsic->swfile, imsic->nr_eix,
					    isel, NULL, *val, -1UL);
			imsic_swfile_extirq_update(vcpu);
		} else
			rc = imsic_mrif_rmw(imsic->swfile, imsic->nr_eix,
					    isel, val, 0, 0);
	}

	read_unlock_irqrestore(&imsic->vsfile_lock, flags);

	if (!rc && vsfile_cpu >= 0)
		rc = imsic_vsfile_rw(vsfile_hgei, vsfile_cpu, imsic->nr_eix,
				     isel, write, val);

out_unlock:
	mutex_unlock(&vcpu->mutex);
	return rc;
}

int kvm_riscv_aia_imsic_has_attr(struct kvm *kvm, unsigned long type)
{
	u32 isel, vcpu_id;
	struct imsic *imsic;
	struct kvm_vcpu *vcpu;

	if (!kvm_riscv_aia_initialized(kvm))
		return -ENODEV;

	vcpu_id = KVM_DEV_RISCV_AIA_IMSIC_GET_VCPU(type);
	vcpu = kvm_get_vcpu_by_id(kvm, vcpu_id);
	if (!vcpu)
		return -ENODEV;

	imsic = vcpu->arch.aia_context.imsic_state;
	if (!imsic)
		return -ENODEV;

	isel = KVM_DEV_RISCV_AIA_IMSIC_GET_ISEL(type);
	return imsic_mrif_isel_check(imsic->nr_eix, isel);
}

void kvm_riscv_vcpu_aia_imsic_reset(struct kvm_vcpu *vcpu)
{
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;

	if (!imsic)
		return;

	kvm_riscv_vcpu_aia_imsic_release(vcpu, -1);

	/* The IOMMU can still set pending bits while the vCPU is in reset. */
	guard(write_lock_irqsave)(&imsic->vsfile_lock);
	imsic->swfile->eidelivery = 0;
	imsic->swfile->eithreshold = 0;
	for (unsigned int i = 0; i < ARRAY_SIZE(imsic->swfile->eix); i++) {
		struct imsic_mrif_eix *eix = &imsic->swfile->eix[i];

		for (unsigned int j = 0; j < ARRAY_SIZE(eix->eip); j++) {
			WRITE_ONCE(eix->eie[j], 0);
			xchg(&eix->eip[j], 0);
		}
	}
	imsic_swfile_extirq_update(vcpu);
}

int kvm_riscv_vcpu_aia_imsic_inject(struct kvm_vcpu *vcpu,
				    u32 guest_index, u32 offset, u32 iid)
{
	unsigned long flags;
	struct imsic_mrif_eix *eix;
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;

	/* We only emulate one IMSIC MMIO page for each Guest VCPU */
	if (!imsic || !iid || guest_index ||
	    (offset != IMSIC_MMIO_SETIPNUM_LE &&
	     offset != IMSIC_MMIO_SETIPNUM_BE))
		return -ENODEV;

	iid = (offset == IMSIC_MMIO_SETIPNUM_BE) ? __swab32(iid) : iid;
	if (imsic->nr_msis <= iid)
		return -EINVAL;

	read_lock_irqsave(&imsic->vsfile_lock, flags);

	if (imsic->vsfile_cpu >= 0) {
		writel(iid, imsic->vsfile_va + IMSIC_MMIO_SETIPNUM_LE);
	} else {
		eix = &imsic->swfile->eix[iid / BITS_PER_TYPE(u64)];
		set_bit(iid & (BITS_PER_TYPE(u64) - 1), eix->eip);
		imsic_swfile_extirq_update(vcpu);
	}

	read_unlock_irqrestore(&imsic->vsfile_lock, flags);

	return 0;
}

static int imsic_mmio_read(struct kvm_vcpu *vcpu, struct kvm_io_device *dev,
			   gpa_t addr, int len, void *val)
{
	if (len != 4 || (addr & 0x3) != 0)
		return -EOPNOTSUPP;

	*((u32 *)val) = 0;

	return 0;
}

static int imsic_mmio_write(struct kvm_vcpu *vcpu, struct kvm_io_device *dev,
			    gpa_t addr, int len, const void *val)
{
	struct kvm_msi msi = { 0 };

	if (len != 4 || (addr & 0x3) != 0)
		return -EOPNOTSUPP;

	msi.address_hi = addr >> 32;
	msi.address_lo = (u32)addr;
	msi.data = *((const u32 *)val);
	kvm_riscv_aia_inject_msi(vcpu->kvm, &msi);

	return 0;
};

static struct kvm_io_device_ops imsic_iodoev_ops = {
	.read = imsic_mmio_read,
	.write = imsic_mmio_write,
};

int kvm_riscv_vcpu_aia_imsic_init(struct kvm_vcpu *vcpu)
{
	int ret = 0;
	struct imsic *imsic;
	struct page *swfile_page;
	struct kvm *kvm = vcpu->kvm;

	/* Fail if we have zero IDs */
	if (!kvm->arch.aia.nr_ids)
		return -EINVAL;

	/* Allocate IMSIC context */
	imsic = kzalloc_obj(*imsic, GFP_KERNEL_ACCOUNT);
	if (!imsic)
		return -ENOMEM;
	vcpu->arch.aia_context.imsic_state = imsic;

	/* Setup IMSIC context  */
	imsic->vcpu = vcpu;
	imsic->nr_msis = kvm->arch.aia.nr_ids + 1;
	rwlock_init(&imsic->vsfile_lock);
	raw_spin_lock_init(&imsic->vsfile_hgei_lock);
	imsic->nr_eix = BITS_TO_U64(imsic->nr_msis);
	imsic->nr_hw_eix = BITS_TO_U64(kvm_riscv_aia_max_ids);
	imsic->vsfile_hgei = imsic->vsfile_cpu = -1;

	/* Setup IMSIC SW-file */
	swfile_page = alloc_pages(GFP_KERNEL_ACCOUNT | __GFP_ZERO,
				  get_order(sizeof(*imsic->swfile)));
	if (!swfile_page) {
		ret = -ENOMEM;
		goto fail_free_imsic;
	}
	imsic->swfile = page_to_virt(swfile_page);
	imsic->swfile_pa = page_to_phys(swfile_page);
	raw_spin_lock_init(&imsic->swfile_extirq_lock);

	/* Setup IO device */
	kvm_iodevice_init(&imsic->iodev, &imsic_iodoev_ops);
	mutex_lock(&kvm->slots_lock);
	ret = kvm_io_bus_register_dev(kvm, KVM_MMIO_BUS,
				      vcpu->arch.aia_context.imsic_addr,
				      KVM_DEV_RISCV_IMSIC_SIZE,
				      &imsic->iodev);
	mutex_unlock(&kvm->slots_lock);
	if (ret)
		goto fail_free_swfile;

	return 0;

fail_free_swfile:
	free_pages((unsigned long)imsic->swfile,
		   get_order(sizeof(*imsic->swfile)));
fail_free_imsic:
	vcpu->arch.aia_context.imsic_state = NULL;
	kfree(imsic);
	return ret;
}

void kvm_riscv_vcpu_aia_imsic_cleanup(struct kvm_vcpu *vcpu)
{
	struct kvm *kvm = vcpu->kvm;
	struct imsic *imsic = vcpu->arch.aia_context.imsic_state;

	if (!imsic)
		return;

	imsic_vsfile_cleanup(imsic);

	mutex_lock(&kvm->slots_lock);
	kvm_io_bus_unregister_dev(kvm, KVM_MMIO_BUS, &imsic->iodev);
	mutex_unlock(&kvm->slots_lock);

	free_pages((unsigned long)imsic->swfile,
		   get_order(sizeof(*imsic->swfile)));

	vcpu->arch.aia_context.imsic_state = NULL;
	kfree(imsic);
}
