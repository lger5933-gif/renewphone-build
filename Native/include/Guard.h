#ifndef RENEWPHONE_GUARD_H
#define RENEWPHONE_GUARD_H
#include <stdint.h>
#include <stddef.h>
int rd_hash(const uint8_t *, size_t, uint8_t *);
int rd_profile(const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t,uint8_t *,size_t);
int rd_developer(const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t,const char *);
typedef struct rd_link rd_link;
int rd_supported_local(uint32_t addr);
unsigned rd_interface(void);
rd_link *rd_open(uint16_t port);
int rd_probe_port(void);
int rd_tls(rd_link *,const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
int rd_exchange(rd_link *,const uint8_t *,size_t,uint8_t *,size_t);
int rd_install_profile(rd_link *,const uint8_t *,size_t,uint8_t *,size_t);
void rd_close(rd_link *);
#endif
