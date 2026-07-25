#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#ifndef WCF_LAUNCHER_TEST_REPORT
#error "define WCF_LAUNCHER_TEST_REPORT"
#endif

static int present(const char *name) { return getenv(name) == NULL ? 0 : 1; }

int main(int argc, char **argv) {
  int descriptor = open(WCF_LAUNCHER_TEST_REPORT,
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (descriptor < 0) {
    return 90;
  }
  dprintf(descriptor, "argc=%d\n", argc);
  dprintf(descriptor, "argv0=%s\n", argc > 0 ? argv[0] : "");
  dprintf(descriptor, "home=%s\n",
          getenv("HOME") == NULL ? "" : getenv("HOME"));
  dprintf(descriptor, "background=%d\n", present("WCF_BACKGROUND_SERVICE"));
  dprintf(descriptor, "public_dashboard=%d\n",
          present("WCF_ALLOW_PUBLIC_DASHBOARD"));
  dprintf(descriptor, "public_proxy=%d\n", present("WCF_ALLOW_PUBLIC_PROXY"));
  dprintf(descriptor, "download_override=%d\n",
          present("WCF_DOWNLOAD_BASE_URL"));
  dprintf(descriptor, "windows_test=%d\n",
          present("WCF_TEST_LOCAL_MACHINE_ROOT"));
  dprintf(descriptor, "linux_test=%d\n",
          present("WCF_TEST_NATIVE_LINUX_ROUTING"));
  dprintf(descriptor, "browser_test=%d\n",
          present("WCF_TEST_REAL_CHROMIUM_SNAP"));
  dprintf(descriptor, "alert_test=%d\n", present("WCF_LAUNCHER_TEST_NO_ALERT"));
  dprintf(descriptor, "disable_updates=%d\n",
          present("WCF_DISABLE_UPDATE_CHECK"));
  if (close(descriptor) != 0) {
    return 91;
  }
  return 0;
}
