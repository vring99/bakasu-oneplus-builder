### OnePlus 9R - BakaSU Pro 35345 / SUSFS
properties() { '
kernel.string=BakaSU Pro 35345 - OnePlus 9R 4.19.157 / SUSFS
do.devicecheck=0
do.modules=0
do.systemless=0
do.cleanup=1
do.cleanuponabort=0
supported.versions=
supported.patchlevels=
supported.vendorpatchlevels=
'; }
BLOCK=boot;
IS_SLOT_DEVICE=0;
RAMDISK_COMPRESSION=auto;
PATCH_VBMETA_FLAG=0;
NO_VBMETA_PARTITION_PATCH=1;
NO_MAGISK_CHECK=1;
CUSTOMDD='bs=1048576';
. tools/ak3-core.sh;
case "$BLOCK" in */boot) ;; *) abort "Not the single boot partition";; esac;
sha256sum -c payload.sha256 || abort "Package checksum failed";
split_boot;
if [ -s "$SPLITIMG/ramdisk.cpio" ]; then
  magiskboot cpio "$SPLITIMG/ramdisk.cpio" test;
  state=$?;
  case "$state" in
    0) ;;
    1)
      magiskboot cpio "$SPLITIMG/ramdisk.cpio" 'exists .backup/.magisk' || abort "Magisk backup missing";
      magiskboot cpio "$SPLITIMG/ramdisk.cpio" restore || abort "Ramdisk restore failed";
      ;;
    *) abort "Unsupported patched ramdisk";;
  esac;
fi;
flash_boot;
bytes=$(wc -c < "$AKHOME/boot-new.img");
[ "$bytes" -gt 0 ] || abort "Repacked boot image is empty";
expected=$(sha256sum "$AKHOME/boot-new.img" | cut -d ' ' -f1);
actual=$(head -c "$bytes" "$BLOCK" | sha256sum | cut -d ' ' -f1);
[ "$actual" = "$expected" ] || abort "Boot partition readback failed; do not reboot";
ui_print "BakaSU Pro 35345 installed; complete boot readback verified.";
