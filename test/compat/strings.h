/* MSVC には <strings.h> が無いのでテストビルド用に補う */
#ifndef TEST_COMPAT_STRINGS_H
#define TEST_COMPAT_STRINGS_H
#include <string.h>
#ifdef _MSC_VER
#define strncasecmp _strnicmp
#define strcasecmp _stricmp
#endif
#endif
