%global debug_package %{nil}
%global _build_id_links none

Name:           wcf-client
Version:        %{wcf_version}
Release:        1
Summary:        Bypass Gateway Client for local AI visibility and gateway policy
License:        Apache-2.0
URL:            https://bypasslabs.ai
Source0:        wcf-client
Source1:        wcf-client.service
Source2:        wcf-client.desktop
Source3:        README.Linux
Source4:        LICENSE
Source5:        NOTICE
Source6:        THIRD_PARTY_NOTICES.md
Requires:       systemd
Requires:       ca-certificates
Requires:       polkit
Requires:       nss-tools
Requires:       xdg-utils

%description
Local AI traffic visibility with optional Bypass Gateway policy. The package
does not enable the user service or mutate user profiles during install.

%prep

%build

%install
install -D -m 0755 %{SOURCE0} %{buildroot}%{_bindir}/wcf-client
install -D -m 0644 %{SOURCE1} %{buildroot}%{_prefix}/lib/systemd/user/wcf-client.service
install -D -m 0644 %{SOURCE2} %{buildroot}%{_datadir}/applications/wcf-client.desktop
install -D -m 0644 %{SOURCE3} %{buildroot}%{_docdir}/wcf-client/README.Linux
install -D -m 0644 %{SOURCE4} %{buildroot}%{_docdir}/wcf-client/LICENSE
install -D -m 0644 %{SOURCE5} %{buildroot}%{_docdir}/wcf-client/NOTICE
install -D -m 0644 %{SOURCE6} %{buildroot}%{_docdir}/wcf-client/THIRD_PARTY_NOTICES.md

%post
# Reload existing user managers without enabling or restarting any service.
if [ -x /usr/bin/systemctl ]; then
  for unit in $(/usr/bin/systemctl list-units --state=running --no-legend --plain 'user@*.service' 2>/dev/null | awk '{print $1}'); do
    uid=${unit#user@}; uid=${uid%.service}
    case "$uid" in ''|*[!0-9]*) continue ;; esac
    /usr/bin/systemctl --quiet --user --machine="$uid@.host" daemon-reload || :
  done
fi

%files
%{_bindir}/wcf-client
%{_prefix}/lib/systemd/user/wcf-client.service
%{_datadir}/applications/wcf-client.desktop
%dir %{_docdir}/wcf-client
%{_docdir}/wcf-client/README.Linux
%license %{_docdir}/wcf-client/LICENSE
%license %{_docdir}/wcf-client/NOTICE
%license %{_docdir}/wcf-client/THIRD_PARTY_NOTICES.md
