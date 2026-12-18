# scaphandre.spec
#
# Binary-only RPM built by the release workflow from the pre-built,
# stripped release binary plus the systemd unit shipped in the repository.
# Version/Release are injected at build time:
#   rpmbuild --define "version 1.0.2" --define "release 1" ...
# so no edits to this file are needed at release time.
#
# Pre-release suffixes (e.g. 1.1.0-beta1) are stripped from Version
# because rpmbuild forbids hyphens in Version.  The release workflow
# splits them into version=1.1.0 and release=0.beta1 (or 1).

%global debug_package %{nil}

# Defaults so the spec still builds standalone; the release workflow
# overrides both with --define.
%{!?version:%define version 0.0.0}
%{!?release:%define release 1}

Name:           scaphandre
Version:        %{version}
Release:        %{release}%{?dist}
Summary:        Electric power/energy consumption monitoring agent
License:        Apache-2.0
URL:            https://github.com/ehlerst/scaphandre

Requires:       systemd

# The pre-built binary and the systemd unit live in %%_sourcedir.
Source0:        scaphandre
Source1:        scaphandre.service

%description
Scaphandre is an electric power/energy consumption monitoring agent.
It exports metrics via Prometheus, JSON, Riemann, Warp10, and other
backends, reading from RAPL, NVML, and /proc power sensors.

%prep
# Nothing to unpack: Source0/Source1 are plain files.

%build
# Nothing to compile: the release workflow produces the binary.

%install
install -d "%{buildroot}/%{_bindir}"
install -d "%{buildroot}/usr/lib/systemd/system"
install -m 0755 "%{SOURCE0}" "%{buildroot}/%{_bindir}/%{name}"
# Patch ExecStart to use /usr/bin/scaphandre (upstream unit may use /usr/local/bin).
sed 's|ExecStart=/usr/local/bin/%{name}|ExecStart=/usr/bin/%{name}|' \
    "%{SOURCE1}" > "%{buildroot}/usr/lib/systemd/system/%{name}.service"

%files
%attr(0755, root, root) %{_bindir}/%{name}
%config(noreplace) /usr/lib/systemd/system/%{name}.service

%pre
# No pre-install actions required.

%post
systemctl daemon-reload >/dev/null 2>&1 || :
systemctl enable scaphandre.service >/dev/null 2>&1 || :

%preun
# $1 = 1: upgrade in progress -> nothing to do here; %%post reloads the unit.
# $1 = 0: package removal -> stop and disable the service.
if [ "$1" -eq 0 ]; then
    systemctl stop scaphandre.service >/dev/null 2>&1 || :
    systemctl disable scaphandre.service >/dev/null 2>&1 || :
fi

%postun
systemctl daemon-reload >/dev/null 2>&1 || :

%changelog
# Release entries are not maintained in-tree; the version and release are
# stamped by the release workflow via rpmbuild --define.
