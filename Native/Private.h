#include "Guard.h"
#ifdef __APPLE__
#include <OpenSSL/ssl.h>
#include <OpenSSL/pem.h>
#include <OpenSSL/cms.h>
#include <OpenSSL/x509v3.h>
#else
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/cms.h>
#include <openssl/x509v3.h>
#endif
#include <string.h>
#include <stdlib.h>
