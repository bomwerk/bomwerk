/* Minimal stand-in for cJSON 1.7.15 (MIT): only the version macros a scan
   reads and the one function main.c calls. Not the real library. */
#ifndef cJSON__h
#define cJSON__h

#define CJSON_VERSION_MAJOR 1
#define CJSON_VERSION_MINOR 7
#define CJSON_VERSION_PATCH 15

const char *cJSON_Version(void);

#endif
