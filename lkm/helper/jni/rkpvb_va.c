// rkpvb_va - resolve the runtime VA of i2d_ASN1_OCTET_STRING in the zygote's
// conscrypt libcrypto.so, so the kernel module can set a hardware breakpoint
// there. The VA is identical in every app forked from zygote64 (APEX libs are
// loaded once in zygote and inherited copy-on-write), so reading zygote64's own
// maps gives the address Duck Detector will use too.
//
// Usage:
//   rkpvb_va                 -> find zygote64, print the symbol VA as hex
//   rkpvb_va <pid>           -> use this pid's maps instead of zygote64
//   rkpvb_va --sym <name>    -> resolve a different symbol (default below)
//   rkpvb_va --ko <file>     -> describe a kernel object: KO_ARCH, KO_NAME and
//                               KO_VERMAGIC lines, for the loader's install check
//                               of an object built in a fork (docs/custom-lkm.md)
//   rkpvb_va --kimg / --kver / --ko-vermagic
//                            -> the kernel in a boot image, its release and
//                               module vermagic, and an object copy with that
//                               vermagic (rkpvb_kimg.c; rkpvb_lkm.sh make)
//
// Output: a single hex line on stdout (e.g. 0x7b3a4c1200). Diagnostics go to
// stderr. Exit non-zero if the library or symbol is not found.
//
// Deliberately tiny and dependency-free (only libc). The dynsym is located via
// PT_DYNAMIC (works on section-stripped APEX libs) and its length is taken as
// the gap to DT_STRTAB, the layout every standard linker emits.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <elf.h>

static const char *DEFAULT_SYM = "i2d_ASN1_OCTET_STRING";
// Where i2d_ASN1_OCTET_STRING lives: usually exported from the conscrypt APEX
// libcrypto.so; on builds that statically link BoringSSL it is inside
// libjavacrypto.so instead. Try libcrypto.so first, then libjavacrypto.so.
static const char *LIB_NAMES[] = { "libcrypto.so", "libjavacrypto.so" };

static int read_at(int fd, void *buf, size_t n, off_t off)
{
	ssize_t r = pread(fd, buf, n, off);
	return (r == (ssize_t)n) ? 0 : -1;
}

// find zygote64's pid by argv[0]. NB: /proc/<pid>/comm for the zygote reads
// "main" (its main thread's name), not "zygote64", so match cmdline, not comm.
// Normally the loader passes the pid (from pidof) and this is only a fallback.
static int find_zygote64(void)
{
	DIR *d = opendir("/proc");
	struct dirent *e;
	int pid = -1;
	if (!d) return -1;
	while ((e = readdir(d))) {
		char path[280], cmd[64];
		int fd, n;
		if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
		snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
		fd = open(path, O_RDONLY);
		if (fd < 0) continue;
		n = read(fd, cmd, sizeof(cmd) - 1);   // argv[0] is nul-terminated within
		close(fd);
		if (n <= 0) continue;
		cmd[n] = '\0';
		if (!strcmp(cmd, "zygote64")) { pid = atoi(e->d_name); break; }
	}
	closedir(d);
	return pid;
}

// Does path end with "/name"?
static int ends_with_lib(const char *path, const char *name)
{
	size_t lp = strlen(path), ln = strlen(name);
	if (ln + 1 > lp) return 0;
	return path[lp - ln - 1] == '/' && !strcmp(path + lp - ln, name);
}

// In pid's maps, find the library whose basename is `name` and its load base
// (the mapping with file offset 0). A path containing "conscrypt" is preferred
// over any other copy. Fills libpath and returns the base, or 0.
static unsigned long find_lib(int pid, const char *name, char *libpath, size_t plen)
{
	char mp[280];
	FILE *f;
	char line[512];
	unsigned long base = 0;
	int have_apex = 0;
	snprintf(mp, sizeof(mp), "/proc/%d/maps", pid);
	f = fopen(mp, "r");
	if (!f) return 0;
	while (fgets(line, sizeof(line), f)) {
		unsigned long start, end, off;
		char perms[8], path[384];
		path[0] = '\0';
		// format: start-end perms offset dev inode path
		if (sscanf(line, "%lx-%lx %7s %lx %*x:%*x %*u %383[^\n]",
			   &start, &end, perms, &off, path) < 5)
			continue;
		if (off != 0) continue;              // want the ELF-header mapping
		if (!ends_with_lib(path, name)) continue;
		if (base && have_apex) continue;     // already got the preferred copy
		if (!base || (!have_apex && strstr(path, "conscrypt"))) {
			base = start;
			have_apex = strstr(path, "conscrypt") ? 1 : 0;
			snprintf(libpath, plen, "%s", path);
		}
	}
	fclose(f);
	return base;
}

// Parse the ELF at path via program headers; return st_value of sym and the
// minimum PT_LOAD p_vaddr (the link-time bias). Returns 0 on success.
static int elf_symval(const char *path, const char *sym,
		      unsigned long *out_val, unsigned long *out_minvaddr)
{
	int fd = open(path, O_RDONLY), rc = -1;
	Elf64_Ehdr eh;
	Elf64_Phdr *ph = NULL;
	Elf64_Dyn dyn;
	unsigned long dyn_off = 0, dyn_filesz = 0;
	unsigned long symtab_va = 0, strtab_va = 0, syment = sizeof(Elf64_Sym);
	unsigned long minvaddr = ~0UL;
	unsigned long symtab_off, strtab_off, nsyms, i;
	// LOAD segments, to turn a link-time vaddr into a file offset
	struct { unsigned long va, off, sz; } loads[8];
	int nload = 0, j;

	if (fd < 0) return -1;
	if (read_at(fd, &eh, sizeof(eh), 0)) goto done;
	if (memcmp(eh.e_ident, ELFMAG, SELFMAG) || eh.e_ident[EI_CLASS] != ELFCLASS64)
		goto done;

	ph = calloc(eh.e_phnum, sizeof(Elf64_Phdr));
	if (!ph) goto done;
	if (read_at(fd, ph, (size_t)eh.e_phnum * sizeof(Elf64_Phdr), eh.e_phoff))
		goto done;

	for (i = 0; i < eh.e_phnum; i++) {
		if (ph[i].p_type == PT_LOAD) {
			if (ph[i].p_vaddr < minvaddr) minvaddr = ph[i].p_vaddr;
			if (nload < 8) {
				loads[nload].va = ph[i].p_vaddr;
				loads[nload].off = ph[i].p_offset;
				loads[nload].sz = ph[i].p_filesz;
				nload++;
			}
		} else if (ph[i].p_type == PT_DYNAMIC) {
			dyn_off = ph[i].p_offset;
			dyn_filesz = ph[i].p_filesz;
		}
	}
	if (!dyn_off) goto done;

	// walk the dynamic section for SYMTAB / STRTAB / SYMENT (d_ptr are vaddrs)
	for (i = 0; i + sizeof(dyn) <= dyn_filesz; i += sizeof(dyn)) {
		if (read_at(fd, &dyn, sizeof(dyn), dyn_off + i)) goto done;
		if (dyn.d_tag == DT_NULL) break;
		if (dyn.d_tag == DT_SYMTAB) symtab_va = dyn.d_un.d_ptr;
		else if (dyn.d_tag == DT_STRTAB) strtab_va = dyn.d_un.d_ptr;
		else if (dyn.d_tag == DT_SYMENT) syment = dyn.d_un.d_val;
	}
	if (!symtab_va || !strtab_va || strtab_va <= symtab_va) goto done;

	// vaddr -> file offset for symtab and strtab
	symtab_off = strtab_off = 0;
	for (j = 0; j < nload; j++) {
		if (symtab_va >= loads[j].va && symtab_va < loads[j].va + loads[j].sz)
			symtab_off = loads[j].off + (symtab_va - loads[j].va);
		if (strtab_va >= loads[j].va && strtab_va < loads[j].va + loads[j].sz)
			strtab_off = loads[j].off + (strtab_va - loads[j].va);
	}
	if (!symtab_off || !strtab_off) goto done;

	// dynsym runs up to dynstr (standard linker layout)
	nsyms = (strtab_va - symtab_va) / syment;
	if (nsyms == 0 || nsyms > 200000) goto done;

	for (i = 0; i < nsyms; i++) {
		Elf64_Sym s;
		char name[128];
		ssize_t nr;
		if (read_at(fd, &s, sizeof(s), symtab_off + i * syment)) continue;
		if (!s.st_name || !s.st_value) continue;
		nr = pread(fd, name, sizeof(name) - 1, strtab_off + s.st_name);
		if (nr <= 0) continue;
		name[nr] = '\0';
		if (!strcmp(name, sym)) {
			*out_val = s.st_value;
			*out_minvaddr = (minvaddr == ~0UL) ? 0 : minvaddr;
			rc = 0;
			break;
		}
	}
done:
	free(ph);
	if (fd >= 0) close(fd);
	return rc;
}

// --ko: what the loader checks before it accepts an object built elsewhere.
// Reads only the ELF header, the section table, .modinfo and the module
// struct's name; never loads anything. Exit 0 with KO_* lines, 5 if not a
// 64-bit little-endian relocatable ELF.
static int ko_info(const char *path)
{
	Elf64_Ehdr eh;
	Elf64_Shdr *sh = NULL;
	char *shstr = NULL, *info = NULL, name[64] = "", vermagic[256] = "";
	int fd = open(path, O_RDONLY), i, rc = 5;
	if (fd < 0) { fprintf(stderr, "rkpvb_va: cannot open %s\n", path); return 5; }
	if (read_at(fd, &eh, sizeof(eh), 0) || memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
	    eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_ident[EI_DATA] != ELFDATA2LSB ||
	    eh.e_type != ET_REL || eh.e_shentsize != sizeof(Elf64_Shdr) ||
	    !eh.e_shnum || eh.e_shnum > 4096 || eh.e_shstrndx >= eh.e_shnum)
		goto out;
	sh = calloc(eh.e_shnum, sizeof(*sh));
	if (!sh || read_at(fd, sh, eh.e_shnum * sizeof(*sh), eh.e_shoff))
		goto out;
	if (sh[eh.e_shstrndx].sh_size > (1 << 20))
		goto out;
	shstr = calloc(1, sh[eh.e_shstrndx].sh_size + 1);
	if (!shstr || read_at(fd, shstr, sh[eh.e_shstrndx].sh_size, sh[eh.e_shstrndx].sh_offset))
		goto out;
	for (i = 0; i < eh.e_shnum; i++) {
		const char *sn;
		if (sh[i].sh_name >= sh[eh.e_shstrndx].sh_size) continue;
		sn = shstr + sh[i].sh_name;
		if (!strcmp(sn, ".modinfo") && sh[i].sh_size && sh[i].sh_size < (1 << 16)) {
			size_t off = 0;
			info = calloc(1, sh[i].sh_size + 1);
			if (!info || read_at(fd, info, sh[i].sh_size, sh[i].sh_offset)) { free(info); info = NULL; continue; }
			while (off < sh[i].sh_size) {          // NUL-separated key=value strings
				const char *e = info + off;
				size_t l = strlen(e);
				if (!strncmp(e, "vermagic=", 9) && !vermagic[0])
					snprintf(vermagic, sizeof(vermagic), "%s", e + 9);
				else if (!strncmp(e, "name=", 5) && !name[0])
					snprintf(name, sizeof(name), "%s", e + 5);
				off += l + 1;
			}
		} else if (!strcmp(sn, ".gnu.linkonce.this_module") && !name[0] && sh[i].sh_size > 24 + 56) {
			// struct module { enum module_state state; struct list_head list; char name[56]; ... }:
			// the name sits at offset 24 on every 64-bit kernel; 4.9 has no name= in .modinfo
			char n[57] = "";
			if (!read_at(fd, n, 56, sh[i].sh_offset + 24))
				snprintf(name, sizeof(name), "%s", n);
		}
	}
	printf("KO_ARCH=%s\n", eh.e_machine == EM_AARCH64 ? "aarch64" : "other");
	printf("KO_NAME=%s\n", name);
	printf("KO_VERMAGIC=%s\n", vermagic);
	rc = 0;
out:
	if (rc) fprintf(stderr, "rkpvb_va: %s is not a 64-bit kernel object\n", path);
	free(info); free(shstr); free(sh);
	close(fd);
	return rc;
}

// Dynamic BoringSSL X509 layout detector (no per-device hashes):
// Verifies ARM64 instructions in exported libcrypto.so symbols and resolves
// exported i2d_X509 + EVP_DigestVerify along with the verified der_mode:
//   der_mode=1: classic cert_info layout (Android 12-16)
//   der_mode=2: flat CRYPTO_BUFFER layout (Android 17+)
static int elf_vaddr_to_off(int fd, unsigned long vaddr, off_t *out_off)
{
	Elf64_Ehdr eh;
	Elf64_Phdr ph;
	unsigned int i;

	if (read_at(fd, &eh, sizeof(eh), 0))
		return -1;
	for (i = 0; i < eh.e_phnum; i++) {
		if (read_at(fd, &ph, sizeof(ph), (off_t)(eh.e_phoff + i * sizeof(ph))))
			return -1;
		if (ph.p_type == PT_LOAD && vaddr >= ph.p_vaddr && vaddr < ph.p_vaddr + ph.p_filesz) {
			*out_off = (off_t)(ph.p_offset + (vaddr - ph.p_vaddr));
			return 0;
		}
	}
	return -1;
}

static int elf_read_insns(int fd, unsigned long vaddr, uint32_t *buf, size_t n)
{
	off_t off = 0;
	if (elf_vaddr_to_off(fd, vaddr, &off))
		return -1;
	return read_at(fd, buf, n * sizeof(uint32_t), off);
}

static unsigned long decode_bl_target(unsigned long pc, uint32_t insn)
{
	int32_t imm;
	if ((insn & 0xFC000000U) != 0x94000000U)
		return 0;
	imm = (int32_t)(insn & 0x03FFFFFFU);
	if (imm & 0x02000000)
		imm |= (int32_t)0xFC000000U;
	return (unsigned long)((int64_t)pc + (int64_t)imm * 4);
}

// Verify that libcrypto uses BoringSSL's 24-byte ASN1_ENCODING {enc, len, CRYPTO_BUFFER *buf}
// layout where asn1_enc_free frees +0x10 via CRYPTO_BUFFER_free and asn1_enc_restore checks
// +0x08 (len) == 0. Returns 1 when verified, 0 otherwise.
static int verify_boringssl_enc_layout(int fd, const char *libpath)
{
	unsigned long sym_free = 0, sym_cbfree = 0, sym_item_i2d = 0, mv = 0;
	unsigned long ex_free = 0, ex_i2d = 0;
	uint32_t stub[32], body[240], callee[40];
	int i, k, enc_free_ok = 0, enc_rest_ok = 0;

	if (elf_symval(libpath, "ASN1_item_free", &sym_free, &mv) ||
	    elf_symval(libpath, "CRYPTO_BUFFER_free", &sym_cbfree, &mv) ||
	    elf_symval(libpath, "ASN1_item_i2d", &sym_item_i2d, &mv))
		return 0;

	if (!elf_read_insns(fd, sym_free, stub, 24)) {
		for (i = 0; i < 24; i++) {
			ex_free = decode_bl_target(sym_free + (unsigned long)i * 4, stub[i]);
			if (ex_free)
				break;
		}
	}
	if (ex_free && !elf_read_insns(fd, ex_free, body, 240)) {
		for (i = 0; i < 240 && !enc_free_ok; i++) {
			unsigned long tgt = decode_bl_target(ex_free + (unsigned long)i * 4, body[i]);
			int has_ldrsw18 = 0, has_ldr10_x0 = 0, has_cb_bl = 0;
			if (!tgt || elf_read_insns(fd, tgt, callee, 40))
				continue;
			for (k = 0; k < 40; k++) {
				// ldrsw x?, [x?, #0x18]: imm12 = 0x18/4 = 6 -> (6<<10)=0x1800
				if ((callee[k] & 0xFFFFFC00U) == 0xB9801800U)
					has_ldrsw18 = 1;
				// ldr x0, [x?, #0x10]: imm12 = 0x10/8 = 2 -> (2<<10)=0x0800, Rt=0
				if ((callee[k] & 0xFFFFFC1FU) == 0xF9400800U)
					has_ldr10_x0 = 1;
				if (decode_bl_target(tgt + (unsigned long)k * 4, callee[k]) == sym_cbfree)
					has_cb_bl = 1;
			}
			if (has_ldrsw18 && has_ldr10_x0 && has_cb_bl)
				enc_free_ok = 1;
		}
	}

	if (!elf_read_insns(fd, sym_item_i2d, stub, 32)) {
		for (i = 0; i < 32; i++) {
			ex_i2d = decode_bl_target(sym_item_i2d + (unsigned long)i * 4, stub[i]);
			if (ex_i2d)
				break;
		}
	}
	if (ex_i2d && !elf_read_insns(fd, ex_i2d, body, 200)) {
		for (i = 0; i < 200 && !enc_rest_ok; i++) {
			unsigned long tgt = decode_bl_target(ex_i2d + (unsigned long)i * 4, body[i]);
			int has_ldrsw18 = 0, has_len_cbz = 0;
			if (!tgt || elf_read_insns(fd, tgt, callee, 40))
				continue;
			for (k = 0; k < 40; k++) {
				if ((callee[k] & 0xFFFFFC00U) == 0xB9801800U)
					has_ldrsw18 = 1;
				// ldr xRt, [x?, #0x8] followed by cbz xRt, ...
				if (k + 1 < 40 && (callee[k] & 0xFFFFFC00U) == 0xF9400400U) {
					uint32_t rt = callee[k] & 31U;
					if ((callee[k + 1] & 0xFF00001FU) == (0xB4000000U | rt))
						has_len_cbz = 1;
				}
			}
			if (has_ldrsw18 && has_len_cbz)
				enc_rest_ok = 1;
		}
	}

	return enc_free_ok && enc_rest_ok;
}

// Detect BoringSSL X509 struct layout in libpath and resolve i2d_X509/EVP_DigestVerify VAs.
// Returns 0 and sets out_mode (1=classic cert_info with CRYPTO_BUFFER ASN1_ENCODING,
// 2=flat CRYPTO_BUFFER) on verified match, or -1 to safely fall back to der_mode=0.
static int detect_der_layout(const char *libpath, unsigned long base,
			     int *out_mode, unsigned long *out_encode,
			     unsigned long *out_verify)
{
	unsigned long sym_i2d = 0, sym_ver = 0, sym_ext = 0, sym_sig = 0, sym_cinf = 0;
	unsigned long mv = 0;
	uint32_t ext_code[16], sig_code[12], i2d_code[24], sub_code[64], tbs_code[24];
	int fd, i;

	*out_mode = 0;
	*out_encode = 0;
	*out_verify = 0;

	if (elf_symval(libpath, "i2d_X509", &sym_i2d, &mv) ||
	    elf_symval(libpath, "EVP_DigestVerify", &sym_ver, &mv) ||
	    elf_symval(libpath, "X509_get_ext", &sym_ext, &mv) ||
	    elf_symval(libpath, "X509_get0_signature", &sym_sig, &mv))
		return -1;

	fd = open(libpath, O_RDONLY);
	if (fd < 0)
		return -1;
	if (elf_read_insns(fd, sym_ext, ext_code, 16) ||
	    elf_read_insns(fd, sym_sig, sig_code, 12)) {
		close(fd);
		return -1;
	}

	// Mode 1: classic cert_info layout (Android 12-16)
	// X509_get_ext: ldr xR, [x0, #0] followed by ldr x0, [xR, #0x48]
	// X509_get0_signature: ldr x?, [x2, #0x10]
	// X509_CINF_it -> ASN1_AUX.enc_offset == 0x50
	// ASN1_ENCODING layout verified as {enc, len, CRYPTO_BUFFER *buf}
	{
		int has_ext1 = 0, has_sig1 = 0, has_enc50 = 0;
		for (i = 0; i + 1 < 12; i++) {
			uint32_t a = ext_code[i], b = ext_code[i + 1];
			// ldr xRt, [x0, #0]: 0xF9400000 | Rt
			if ((a & 0xFFFFFFE0U) == 0xF9400000U) {
				uint32_t rt = a & 31U;
				// ldr x0, [xRt, #0x48]: imm12 = 0x48/8 = 9 -> (9<<10)=0x2400
				if (b == (0xF9402400U | (rt << 5))) {
					has_ext1 = 1;
					break;
				}
			}
		}
		for (i = 0; i < 12; i++) {
			// ldr x?, [x2, #0x10]: imm12 = 2 -> (2<<10)=0x800, Rn=2 -> (2<<5)=0x40
			if ((sig_code[i] & 0xFFFFFFE0U) == 0xF9400840U) {
				has_sig1 = 1;
				break;
			}
		}
		if (has_ext1 && has_sig1 && !elf_symval(libpath, "X509_CINF_it", &sym_cinf, &mv)) {
			off_t off = 0;
			uint64_t funcs_va = 0;
			uint32_t enc_off = 0;
			if (!elf_vaddr_to_off(fd, sym_cinf + 24, &off) &&
			    !read_at(fd, &funcs_va, sizeof(funcs_va), off) &&
			    funcs_va &&
			    !elf_vaddr_to_off(fd, (unsigned long)funcs_va + 24, &off) &&
			    !read_at(fd, &enc_off, sizeof(enc_off), off) &&
			    enc_off == 0x50U)
				has_enc50 = 1;
		}
		if (has_ext1 && has_sig1 && has_enc50 && verify_boringssl_enc_layout(fd, libpath)) {
			close(fd);
			*out_mode = 1;
			*out_encode = base + (sym_i2d - mv);
			*out_verify = base + (sym_ver - mv);
			return 0;
		}
	}

	// Mode 2: flat CRYPTO_BUFFER layout (Android 17+)
	// X509_get_ext: ldr x?, [x?, #0xc0]
	// X509_get0_signature: add x?, x2, #0xd8
	// i2d_X509 -> bl callee -> bl x509_marshal_tbs_cert contains ldr x?, [x1, #0xf0] + cbnz
	{
		int has_ext2 = 0, has_sig2 = 0, has_f0 = 0;
		for (i = 0; i < 16; i++) {
			// ldr x?, [x?, #0xc0]: imm12 = 0xc0/8 = 24 -> (24<<10)=0x6000
			if ((ext_code[i] & 0xFFFFFC00U) == 0xF9406000U) {
				has_ext2 = 1;
				break;
			}
		}
		for (i = 0; i < 12; i++) {
			// add x?, x2, #0xd8: (0xd8<<10)=0x36000, Rn=2 -> 0x40
			if ((sig_code[i] & 0xFFFFFFE0U) == 0x91036040U) {
				has_sig2 = 1;
				break;
			}
		}
		if (has_ext2 && has_sig2 && !elf_read_insns(fd, sym_i2d, i2d_code, 24)) {
			unsigned long sub = 0;
			for (i = 0; i < 24; i++) {
				sub = decode_bl_target(sym_i2d + (unsigned long)i * 4, i2d_code[i]);
				if (sub)
					break;
			}
			if (sub && !elf_read_insns(fd, sub, sub_code, 64)) {
				int j, k;
				for (j = 0; j < 64 && !has_f0; j++) {
					unsigned long tbs_fn = decode_bl_target(sub + (unsigned long)j * 4, sub_code[j]);
					if (!tbs_fn || elf_read_insns(fd, tbs_fn, tbs_code, 24))
						continue;
					for (k = 0; k + 1 < 24; k++) {
						// ldr xRt, [x1, #0xf0]: imm12 = 0xf0/8 = 30 -> (30<<10)=0x7800, Rn=1 -> 0x20
						if ((tbs_code[k] & 0xFFFFFFE0U) == 0xF9407820U) {
							uint32_t rt = tbs_code[k] & 31U;
							// cbnz xRt, ...
							if ((tbs_code[k + 1] & 0xFF00001FU) == (0xB5000000U | rt)) {
								has_f0 = 1;
								break;
							}
						}
					}
				}
			}
		}
		if (has_ext2 && has_sig2 && has_f0) {
			close(fd);
			*out_mode = 2;
			*out_encode = base + (sym_i2d - mv);
			*out_verify = base + (sym_ver - mv);
			return 0;
		}
	}

	close(fd);
	return -1;
}

// Detect BoringSSL X509_NAME_ENTRY value layout (1=pointer at +0x8 for A12-16,
// 2=inline ASN1_STRING at +0x8 for A17+) and resolve i2d_X509_NAME VA.
// Returns 0 on verified match, -1 to safely leave bp_name/name_mode disabled.
static int detect_name_layout(const char *libpath, unsigned long base,
			      int *out_mode, unsigned long *out_bp_name)
{
	unsigned long sym_i2d_name = 0, sym_cnt = 0, sym_obj = 0, sym_data = 0, mv = 0;
	uint32_t cnt_code[12], obj_code[8], data_code[8];
	int fd, i, has_cnt = 0, has_obj = 0, mode = 0;

	*out_mode = 0;
	*out_bp_name = 0;

	if (elf_symval(libpath, "i2d_X509_NAME", &sym_i2d_name, &mv) ||
	    elf_symval(libpath, "X509_NAME_entry_count", &sym_cnt, &mv) ||
	    elf_symval(libpath, "X509_NAME_ENTRY_get_object", &sym_obj, &mv) ||
	    elf_symval(libpath, "X509_NAME_ENTRY_get_data", &sym_data, &mv))
		return -1;

	fd = open(libpath, O_RDONLY);
	if (fd < 0)
		return -1;
	if (elf_read_insns(fd, sym_cnt, cnt_code, 12) ||
	    elf_read_insns(fd, sym_obj, obj_code, 8) ||
	    elf_read_insns(fd, sym_data, data_code, 8)) {
		close(fd);
		return -1;
	}
	close(fd);

	for (i = 0; i < 12; i++) {
		// ldr x?, [x0, #0]: 0xF9400000 | Rt
		if ((cnt_code[i] & 0xFFFFFFE0U) == 0xF9400000U) {
			has_cnt = 1;
			break;
		}
	}
	for (i = 0; i < 8; i++) {
		// ldr x0, [x0, #0]: 0xF9400000
		if (obj_code[i] == 0xF9400000U) {
			has_obj = 1;
			break;
		}
	}
	for (i = 0; i < 8; i++) {
		// Mode 1 (A12-16): ldr x0, [x0, #0x8] -> 0xF9400400
		if (data_code[i] == 0xF9400400U) {
			mode = 1;
			break;
		}
		// Mode 2 (A17+): add x?, x0, #0x8 -> 0x91002000 | Rd
		if ((data_code[i] & 0xFFFFFFE0U) == 0x91002000U) {
			mode = 2;
			break;
		}
	}

	if (!has_cnt || !has_obj || !mode)
		return -1;

	*out_mode = mode;
	*out_bp_name = base + (sym_i2d_name - mv);
	return 0;
}

// --has-rkp <xml>: inspect only <Certificate> blocks in a keybox XML and check
// whether any decoded public certificate contains RKP provisioning OID
// 1.3.6.1.4.1.11129.2.1.30 (DER: 06 0a 2b 06 01 04 01 d6 79 02 01 1e).
// Never parses or prints <PrivateKey>. Exit 0 if RKP found, 1 if non-RKP, 2 on error.
static int b64_val(int c)
{
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

static int has_rkp_keybox(const char *path)
{
	static const unsigned char RKP_OID_DER[12] = {
		0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x1e
	};
	FILE *f = fopen(path, "r");
	char line[1024];
	int in_cert = 0, in_pem = 0, found = 0;
	unsigned char win[12];
	size_t wlen = 0;
	unsigned int acc = 0;
	int bits = 0;

	if (!f) {
		fprintf(stderr, "rkpvb_va: cannot open %s\n", path);
		return 2;
	}
	while (fgets(line, sizeof(line), f)) {
		const char *p = line;
		if (!in_cert) {
			const char *s = strstr(line, "<Certificate");
			if (!s) continue;
			in_cert = 1;
			p = s;
		}
		if (strstr(p, "-----BEGIN CERTIFICATE-----")) {
			in_pem = 1;
			acc = 0; bits = 0; wlen = 0;
			continue;
		}
		if (strstr(p, "-----END CERTIFICATE-----")) {
			in_pem = 0;
			acc = 0; bits = 0; wlen = 0;
		}
		if (in_pem) {
			const char *q;
			for (q = p; *q; q++) {
				int v;
				if (*q == '=' || *q == '<') break;
				v = b64_val((unsigned char)*q);
				if (v < 0) continue;
				acc = (acc << 6) | (unsigned int)v;
				bits += 6;
				if (bits >= 8) {
					unsigned char byte = (unsigned char)((acc >> (bits - 8)) & 0xff);
					bits -= 8;
					if (wlen < sizeof(win)) {
						win[wlen++] = byte;
					} else {
						memmove(win, win + 1, sizeof(win) - 1);
						win[sizeof(win) - 1] = byte;
					}
					if (wlen == sizeof(win) && !memcmp(win, RKP_OID_DER, sizeof(win))) {
						found = 1;
						break;
					}
				}
			}
		}
		if (found) break;
		if (strstr(p, "</Certificate>")) {
			in_cert = 0;
			in_pem = 0;
			acc = 0; bits = 0; wlen = 0;
		}
	}
	fclose(f);
	printf("RKP_KEYBOX=%d\n", found ? 1 : 0);
	return found ? 0 : 1;
}

int kimg_main(int argc, char **argv);   // rkpvb_kimg.c

int main(int argc, char **argv)
{
	int pid = -1;
	int all_mode = 0;
	const char *sym = DEFAULT_SYM;
	char libpath[384];
	unsigned long base, stval, minva, va;
	size_t h;
	int i;

	const char *elf_only = NULL;
	const char *probe_lib = NULL;
	if ((i = kimg_main(argc, argv)) >= 0) return i;
	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--sym") && i + 1 < argc) sym = argv[++i];
		else if (!strcmp(argv[i], "--elf") && i + 1 < argc) elf_only = argv[++i];
		else if (!strcmp(argv[i], "--probe-lib") && i + 1 < argc) probe_lib = argv[++i];
		else if (!strcmp(argv[i], "--ko") && i + 1 < argc) return ko_info(argv[++i]);
		else if (!strcmp(argv[i], "--has-rkp") && i + 1 < argc) return has_rkp_keybox(argv[++i]);
		else if (!strcmp(argv[i], "--all")) all_mode = 1;
		else pid = atoi(argv[i]);
	}
	if (probe_lib) {
		int dmode = 0, nmode = 0;
		unsigned long enc_va = 0, ver_va = 0, name_va = 0;
		int der_ok = (detect_der_layout(probe_lib, 0, &dmode, &enc_va, &ver_va) == 0);
		int name_ok = (detect_name_layout(probe_lib, 0, &nmode, &name_va) == 0);
		if (der_ok)
			printf("der_mode=%d\nbp_encode=0x%lx\nbp_verify=0x%lx\n", dmode, enc_va, ver_va);
		else
			printf("der_mode=0\n");
		if (name_ok)
			printf("name_mode=%d\nbp_name=0x%lx\n", nmode, name_va);
		else
			printf("name_mode=0\n");
		return (der_ok || name_ok) ? 0 : 1;
	}
	// self-test: resolve a symbol's st_value straight from an ELF file, no /proc
	if (elf_only) {
		unsigned long v, mv;
		if (elf_symval(elf_only, sym, &v, &mv)) {
			fprintf(stderr, "rkpvb_va: %s not found in %s\n", sym, elf_only);
			return 4;
		}
		printf("st_value=0x%lx minvaddr=0x%lx\n", v, mv);
		return 0;
	}
	if (pid <= 0) pid = find_zygote64();
	if (pid <= 0) { fprintf(stderr, "rkpvb_va: zygote64 not found\n"); return 2; }

	// Try each candidate library; accept the first that actually has the symbol.
	base = 0;
	stval = 0;
	for (h = 0; h < sizeof(LIB_NAMES) / sizeof(LIB_NAMES[0]); h++) {
		unsigned long b = find_lib(pid, LIB_NAMES[h], libpath, sizeof(libpath));
		if (!b) continue;
		if (!elf_symval(libpath, sym, &stval, &minva)) { base = b; break; }
	}
	if (!base) {
		fprintf(stderr, "rkpvb_va: %s not found in libcrypto.so/libjavacrypto.so of pid %d\n",
			sym, pid);
		return 3;
	}

	va = base + (stval - minva);
	fprintf(stderr, "rkpvb_va: %s @ %s base=0x%lx st_value=0x%lx -> 0x%lx\n",
		sym, libpath, base, stval, va);
	if (all_mode) {
		int dmode = 0, nmode = 0;
		unsigned long enc_va = 0, ver_va = 0, name_va = 0;
		printf("bp_addr=0x%lx\n", va);
		if (detect_der_layout(libpath, base, &dmode, &enc_va, &ver_va) == 0 &&
		    dmode > 0 && enc_va && ver_va) {
			printf("der_mode=%d\n", dmode);
			printf("bp_encode=0x%lx\n", enc_va);
			printf("bp_verify=0x%lx\n", ver_va);
		}
		if (detect_name_layout(libpath, base, &nmode, &name_va) == 0 &&
		    nmode > 0 && name_va) {
			printf("name_mode=%d\n", nmode);
			printf("bp_name=0x%lx\n", name_va);
		}
		return 0;
	}
	printf("0x%lx\n", va);
	return 0;
}
