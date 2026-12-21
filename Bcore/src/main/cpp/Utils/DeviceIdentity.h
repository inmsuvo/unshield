#ifndef FORTIFY_DEVICE_IDENTITY_H
#define FORTIFY_DEVICE_IDENTITY_H

bool DeviceIdentity_isCpuinfoPath(const char *pathname);
int  DeviceIdentity_openCpuinfo();
bool DeviceIdentity_isVersionPath(const char *pathname);
int  DeviceIdentity_openVersion();

#endif
