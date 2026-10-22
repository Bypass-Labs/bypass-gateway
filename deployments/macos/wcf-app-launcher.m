#import <AppKit/AppKit.h>

#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <mach/machine.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <limits.h>

#if defined(WCF_LAUNCHER_PRODUCTION_BUILD) && defined(WCF_LAUNCHER_TEST_BUILD)
#error "choose exactly one WCF launcher build mode"
#elif defined(WCF_LAUNCHER_PRODUCTION_BUILD)
#ifdef WCF_LAUNCHER_TEST_TARGET
#error "a production WCF launcher cannot override its protected client path"
#endif
static const char WCFClientPath[] =
    "/Library/Application Support/WebCook/WCF Client/wcf-client";
#elif defined(WCF_LAUNCHER_TEST_BUILD)
#ifndef WCF_LAUNCHER_TEST_TARGET
#error "a WCF launcher test build requires WCF_LAUNCHER_TEST_TARGET"
#endif
static const char WCFClientPath[] = WCF_LAUNCHER_TEST_TARGET;
#else
#error "define exactly one WCF launcher build mode"
#endif

extern char **environ;

enum {
  WCFLauncherValidationFailure = 70,
  WCFLauncherEnvironmentFailure = 71,
  WCFLauncherExecutionFailure = 72,
};

typedef struct {
  int targetFD;
  int parentFD;
  struct stat identity;
  char leaf[NAME_MAX + 1];
} WCFValidatedTarget;

static bool WCFReadExactlyAt(int descriptor, void *buffer, size_t length,
                             off_t offset) {
  uint8_t *cursor = buffer;
  size_t remaining = length;
  while (remaining > 0) {
    ssize_t count = pread(descriptor, cursor, remaining, offset);
    if (count < 0 && errno == EINTR) {
      continue;
    }
    if (count <= 0) {
      return false;
    }
    cursor += (size_t)count;
    remaining -= (size_t)count;
    offset += count;
  }
  return true;
}

static uint32_t WCFNormalize32(uint32_t value, bool swapped) {
  return swapped ? OSSwapInt32(value) : value;
}

static uint64_t WCFNormalize64(uint64_t value, bool swapped) {
  return swapped ? OSSwapInt64(value) : value;
}

static bool WCFSupportedCPU(cpu_type_t cpuType) {
  return cpuType == CPU_TYPE_ARM64 || cpuType == CPU_TYPE_X86_64;
}

static bool WCFValidateThinMachO(int descriptor, uint64_t sliceOffset,
                                 uint64_t sliceSize, cpu_type_t expectedCPU) {
  if (sliceOffset > (uint64_t)INT64_MAX ||
      sliceSize < sizeof(struct mach_header_64)) {
    return false;
  }
  struct mach_header_64 header = {0};
  if (!WCFReadExactlyAt(descriptor, &header, sizeof(header),
                        (off_t)sliceOffset)) {
    return false;
  }
  bool swapped = false;
  if (header.magic == MH_MAGIC_64) {
    swapped = false;
  } else if (header.magic == MH_CIGAM_64) {
    swapped = true;
  } else {
    return false;
  }
  cpu_type_t cpuType =
      (cpu_type_t)WCFNormalize32((uint32_t)header.cputype, swapped);
  uint32_t fileType = WCFNormalize32(header.filetype, swapped);
  uint32_t commandCount = WCFNormalize32(header.ncmds, swapped);
  uint32_t commandBytes = WCFNormalize32(header.sizeofcmds, swapped);
  if (!WCFSupportedCPU(cpuType) ||
      (expectedCPU != 0 && cpuType != expectedCPU) || fileType != MH_EXECUTE ||
      commandCount == 0 || commandCount > 4096) {
    return false;
  }
  return commandBytes <= sliceSize - sizeof(struct mach_header_64);
}

static bool WCFRangeInsideFile(uint64_t offset, uint64_t length,
                               uint64_t fileSize) {
  return offset <= fileSize && length <= fileSize - offset;
}

static bool WCFValidateFatMachO(int descriptor, uint32_t magic,
                                uint64_t fileSize) {
  struct fat_header header = {0};
  if (!WCFReadExactlyAt(descriptor, &header, sizeof(header), 0)) {
    return false;
  }
  bool swapped = magic == FAT_CIGAM || magic == FAT_CIGAM_64;
  bool uses64BitEntries = magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64;
  uint32_t architectureCount = WCFNormalize32(header.nfat_arch, swapped);
  if (architectureCount == 0 || architectureCount > 16) {
    return false;
  }
  uint64_t entrySize =
      uses64BitEntries ? sizeof(struct fat_arch_64) : sizeof(struct fat_arch);
  uint64_t tableBytes = (uint64_t)architectureCount * entrySize;
  uint64_t tableEnd = sizeof(struct fat_header) + tableBytes;
  if (!WCFRangeInsideFile(sizeof(struct fat_header), tableBytes, fileSize)) {
    return false;
  }

  uint64_t offsets[16] = {0};
  uint64_t sizes[16] = {0};
  cpu_type_t cpuTypes[16] = {0};
  for (uint32_t index = 0; index < architectureCount; index++) {
    off_t entryOffset =
        (off_t)(sizeof(struct fat_header) + (uint64_t)index * entrySize);
    if (uses64BitEntries) {
      struct fat_arch_64 entry = {0};
      if (!WCFReadExactlyAt(descriptor, &entry, sizeof(entry), entryOffset)) {
        return false;
      }
      cpuTypes[index] =
          (cpu_type_t)WCFNormalize32((uint32_t)entry.cputype, swapped);
      offsets[index] = WCFNormalize64(entry.offset, swapped);
      sizes[index] = WCFNormalize64(entry.size, swapped);
    } else {
      struct fat_arch entry = {0};
      if (!WCFReadExactlyAt(descriptor, &entry, sizeof(entry), entryOffset)) {
        return false;
      }
      cpuTypes[index] =
          (cpu_type_t)WCFNormalize32((uint32_t)entry.cputype, swapped);
      offsets[index] = WCFNormalize32(entry.offset, swapped);
      sizes[index] = WCFNormalize32(entry.size, swapped);
    }
    if (!WCFSupportedCPU(cpuTypes[index]) || offsets[index] < tableEnd ||
        !WCFRangeInsideFile(offsets[index], sizes[index], fileSize) ||
        !WCFValidateThinMachO(descriptor, offsets[index], sizes[index],
                              cpuTypes[index])) {
      return false;
    }
    for (uint32_t prior = 0; prior < index; prior++) {
      if (cpuTypes[prior] == cpuTypes[index]) {
        return false;
      }
      bool disjoint = offsets[prior] + sizes[prior] <= offsets[index] ||
                      offsets[index] + sizes[index] <= offsets[prior];
      if (!disjoint) {
        return false;
      }
    }
  }
  return true;
}

static bool WCFValidateMachO(int descriptor, off_t signedFileSize) {
  if (signedFileSize < (off_t)sizeof(struct mach_header_64)) {
    return false;
  }
  uint64_t fileSize = (uint64_t)signedFileSize;
  uint32_t magic = 0;
  if (!WCFReadExactlyAt(descriptor, &magic, sizeof(magic), 0)) {
    return false;
  }
  if (magic == MH_MAGIC_64 || magic == MH_CIGAM_64) {
    return WCFValidateThinMachO(descriptor, 0, fileSize, 0);
  }
  if (magic == FAT_MAGIC || magic == FAT_CIGAM || magic == FAT_MAGIC_64 ||
      magic == FAT_CIGAM_64) {
    return WCFValidateFatMachO(descriptor, magic, fileSize);
  }
  return false;
}

static bool WCFTrustedDirectory(const struct stat *status) {
  if (!S_ISDIR(status->st_mode) ||
      (status->st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    return false;
  }
#if defined(WCF_LAUNCHER_TEST_BUILD)
  return status->st_uid == 0 || status->st_uid == geteuid();
#else
  return status->st_uid == 0;
#endif
}

static bool WCFDescriptorHasNoWriteACL(int descriptor) {
  errno = 0;
  acl_t accessControlList = acl_get_fd_np(descriptor, ACL_TYPE_EXTENDED);
  if (accessControlList == NULL) {
    return errno == ENOENT;
  }
  bool safe = acl_valid(accessControlList) == 0;
  acl_entry_t entry = NULL;
  int entryID = ACL_FIRST_ENTRY;
  static const acl_perm_t mutationPermissions[] = {
      ACL_WRITE_DATA,     ACL_DELETE,           ACL_APPEND_DATA,
      ACL_DELETE_CHILD,   ACL_WRITE_ATTRIBUTES, ACL_WRITE_EXTATTRIBUTES,
      ACL_WRITE_SECURITY, ACL_CHANGE_OWNER,
  };
  while (safe && acl_get_entry(accessControlList, entryID, &entry) == 0) {
    entryID = ACL_NEXT_ENTRY;
    acl_tag_t tag = ACL_UNDEFINED_TAG;
    if (acl_get_tag_type(entry, &tag) != 0) {
      safe = false;
      break;
    }
    if (tag == ACL_EXTENDED_DENY) {
      continue;
    }
    if (tag != ACL_EXTENDED_ALLOW) {
      safe = false;
      break;
    }
    acl_permset_t permissions = NULL;
    if (acl_get_permset(entry, &permissions) != 0) {
      safe = false;
      break;
    }
    for (size_t index = 0;
         index < sizeof(mutationPermissions) / sizeof(mutationPermissions[0]);
         index++) {
      if (acl_get_perm_np(permissions, mutationPermissions[index]) != 0) {
        safe = false;
        break;
      }
    }
  }
  acl_free(accessControlList);
  return safe;
}

static bool WCFTrustedTarget(const struct stat *status) {
  if (!S_ISREG(status->st_mode) || status->st_nlink != 1 ||
      (status->st_mode & S_IXUSR) == 0 ||
      (status->st_mode & (S_IWGRP | S_IWOTH | S_ISUID | S_ISGID)) != 0) {
    return false;
  }
#if defined(WCF_LAUNCHER_TEST_BUILD)
  return status->st_uid == geteuid();
#else
  return status->st_uid == 0;
#endif
}

static void WCFCloseValidatedTarget(WCFValidatedTarget *target) {
  if (target->targetFD >= 0) {
    close(target->targetFD);
    target->targetFD = -1;
  }
  if (target->parentFD >= 0) {
    close(target->parentFD);
    target->parentFD = -1;
  }
}

static bool WCFOpenValidatedTarget(WCFValidatedTarget *result) {
  result->targetFD = -1;
  result->parentFD = -1;
  result->leaf[0] = '\0';

  size_t pathLength = strlen(WCFClientPath);
  if (pathLength < 2 || pathLength >= PATH_MAX || WCFClientPath[0] != '/' ||
      WCFClientPath[pathLength - 1] == '/') {
    return false;
  }
  char path[PATH_MAX] = {0};
  memcpy(path, WCFClientPath, pathLength + 1);

  int directoryFD = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (directoryFD < 0) {
    return false;
  }
  struct stat directoryStatus = {0};
  if (fstat(directoryFD, &directoryStatus) != 0 ||
      !WCFTrustedDirectory(&directoryStatus) ||
      !WCFDescriptorHasNoWriteACL(directoryFD)) {
    close(directoryFD);
    return false;
  }

  char *component = path + 1;
  for (;;) {
    char *separator = strchr(component, '/');
    bool finalComponent = separator == NULL;
    if (separator != NULL) {
      *separator = '\0';
    }
    size_t componentLength = strlen(component);
    if (componentLength == 0 || componentLength > NAME_MAX ||
        strcmp(component, ".") == 0 || strcmp(component, "..") == 0) {
      close(directoryFD);
      return false;
    }
    if (!finalComponent) {
      int nextFD = openat(directoryFD, component,
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (nextFD < 0) {
        close(directoryFD);
        return false;
      }
      struct stat nextStatus = {0};
      if (fstat(nextFD, &nextStatus) != 0 ||
          !WCFTrustedDirectory(&nextStatus) ||
          !WCFDescriptorHasNoWriteACL(nextFD)) {
        close(nextFD);
        close(directoryFD);
        return false;
      }
      close(directoryFD);
      directoryFD = nextFD;
      component = separator + 1;
      continue;
    }

    int targetFD =
        openat(directoryFD, component, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat targetStatus = {0};
    if (targetFD < 0 || fstat(targetFD, &targetStatus) != 0 ||
        !WCFTrustedTarget(&targetStatus) ||
        !WCFDescriptorHasNoWriteACL(targetFD) ||
        !WCFValidateMachO(targetFD, targetStatus.st_size)) {
      if (targetFD >= 0) {
        close(targetFD);
      }
      close(directoryFD);
      return false;
    }
    memcpy(result->leaf, component, componentLength + 1);
    result->targetFD = targetFD;
    result->parentFD = directoryFD;
    result->identity = targetStatus;
    return true;
  }
}

static bool WCFTargetIdentityUnchanged(const WCFValidatedTarget *target) {
  struct stat openStatus = {0};
  struct stat pathStatus = {0};
  if (fstat(target->targetFD, &openStatus) != 0 ||
      fstatat(target->parentFD, target->leaf, &pathStatus,
              AT_SYMLINK_NOFOLLOW) != 0 ||
      !WCFTrustedTarget(&openStatus) || !WCFTrustedTarget(&pathStatus) ||
      !WCFDescriptorHasNoWriteACL(target->targetFD)) {
    return false;
  }
  const struct stat *statuses[] = {&openStatus, &pathStatus};
  for (size_t index = 0; index < sizeof(statuses) / sizeof(statuses[0]);
       index++) {
    const struct stat *status = statuses[index];
    if (status->st_dev != target->identity.st_dev ||
        status->st_ino != target->identity.st_ino ||
        status->st_uid != target->identity.st_uid ||
        status->st_gid != target->identity.st_gid ||
        status->st_mode != target->identity.st_mode ||
        status->st_nlink != target->identity.st_nlink ||
        status->st_size != target->identity.st_size ||
        status->st_mtimespec.tv_sec != target->identity.st_mtimespec.tv_sec ||
        status->st_mtimespec.tv_nsec != target->identity.st_mtimespec.tv_nsec ||
        status->st_ctimespec.tv_sec != target->identity.st_ctimespec.tv_sec ||
        status->st_ctimespec.tv_nsec != target->identity.st_ctimespec.tv_nsec) {
      return false;
    }
  }
  return true;
}

static bool WCFSanitizeEnvironment(void) {
  static const char *const unsafeVariables[] = {
      "WCF_BACKGROUND_SERVICE",      "WCF_ALLOW_PUBLIC_DASHBOARD",
      "WCF_ALLOW_PUBLIC_PROXY",      "WCF_DOWNLOAD_BASE_URL",
      "WCF_TEST_LOCAL_MACHINE_ROOT", "WCF_TEST_NATIVE_LINUX_ROUTING",
      "WCF_TEST_REAL_CHROMIUM_SNAP",
#if defined(WCF_LAUNCHER_TEST_BUILD)
      "WCF_LAUNCHER_TEST_NO_ALERT",
#endif
  };
  for (size_t index = 0;
       index < sizeof(unsafeVariables) / sizeof(unsafeVariables[0]); index++) {
    if (unsetenv(unsafeVariables[index]) != 0) {
      return false;
    }
  }
  return true;
}

static void WCFPresentFailure(NSString *detail) {
  fprintf(stderr, "Bypass Gateway Client could not open.\n");
#if defined(WCF_LAUNCHER_TEST_BUILD)
  const char *suppressAlert = getenv("WCF_LAUNCHER_TEST_NO_ALERT");
  if (suppressAlert != NULL && strcmp(suppressAlert, "1") == 0) {
    return;
  }
#endif
  [NSApplication sharedApplication];
  [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
  NSAlert *alert = [[NSAlert alloc] init];
  alert.alertStyle = NSAlertStyleCritical;
  alert.messageText = @"Bypass Gateway Client couldn’t open";
  alert.informativeText = detail;
  [alert addButtonWithTitle:@"OK"];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  [NSApp activateIgnoringOtherApps:YES];
#pragma clang diagnostic pop
  [alert runModal];
}

int main(int argc, const char *argv[]) {
  (void)argc;
  (void)argv;
  @autoreleasepool {
    WCFValidatedTarget target = {.targetFD = -1, .parentFD = -1};
    if (!WCFOpenValidatedTarget(&target)) {
      WCFPresentFailure(
          @"The protected Bypass Gateway Client installation is missing or unsafe. "
           "Reinstall Bypass Gateway Client and try again.");
      return WCFLauncherValidationFailure;
    }
    if (!WCFSanitizeEnvironment()) {
      WCFCloseValidatedTarget(&target);
      WCFPresentFailure(
          @"Bypass Gateway Client could not prepare a safe client session. "
           "Restart your Mac and try again.");
      return WCFLauncherEnvironmentFailure;
    }
    if (!WCFTargetIdentityUnchanged(&target)) {
      WCFCloseValidatedTarget(&target);
      WCFPresentFailure(
          @"The protected Bypass Gateway Client installation changed while opening. "
           "Reinstall Bypass Gateway Client and try again.");
      return WCFLauncherValidationFailure;
    }

    char *const clientArguments[] = {(char *)WCFClientPath, NULL};
    execve(WCFClientPath, clientArguments, environ);
    WCFCloseValidatedTarget(&target);
    WCFPresentFailure(
        @"macOS could not start Bypass Gateway Client. Restart your Mac and try again.");
    return WCFLauncherExecutionFailure;
  }
}
