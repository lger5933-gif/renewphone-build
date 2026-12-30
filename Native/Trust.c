#include "Private.h"
static const char root1[]="b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024";
static const char root3[]="63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179";
static const char wwdr[]="dcf21878c77f4198e4b4614f03d696d89c66c66008d4244e1b99161aac91601f";
int rd_hash(const uint8_t *p,size_t n,uint8_t *out){
    return EVP_Digest(p,n,out,NULL,EVP_sha256(),NULL);
}
static X509 *cert(const uint8_t *p,size_t n,const char *pin){
    if(!p || n==0 || n>32768) return NULL;
    if(pin){
        uint8_t hash[32]; const char *hex="0123456789abcdef";
        if(rd_hash(p,n,hash)!=1) return NULL;
        for(int i=0;i<32;i++)
            if(hex[hash[i]>>4]!=pin[2*i] || hex[hash[i]&15]!=pin[2*i+1]) return NULL;
    }
    const uint8_t *end=p+n;
    X509 *x=d2i_X509(NULL,&p,n);
    if(p!=end){ X509_free(x);return NULL; }
    return x;
}
static int subject(X509 *x,int nid,const char *s){
    const X509_NAME *name=X509_get_subject_name(x);
    int idx=X509_NAME_get_index_by_NID(name,nid,-1);
    if(idx<0||X509_NAME_get_index_by_NID(name,nid,idx)>=0) return 0;
    const ASN1_STRING *value=X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name,idx));
    return ASN1_STRING_length(value)==(int)strlen(s) &&
        memcmp(ASN1_STRING_get0_data(value),s,strlen(s))==0;
}
int rd_profile(const uint8_t *p,size_t n,const uint8_t *r,size_t rn,const uint8_t *g,size_t gn,
               uint8_t *out,size_t cap){
    if(!p||!n||n>1048576||!out)return 0;
    int rc=0;
    const uint8_t *end=p+n;
    CMS_ContentInfo *cms=d2i_CMS_ContentInfo(NULL,&p,n);
    X509 *one=cert(r,rn,root1),*three=cert(g,gn,root3);
    X509_STORE *store=X509_STORE_new(); BIO *body=BIO_new(BIO_s_mem());
    STACK_OF(X509) *signers=NULL;
    if(!cms||p!=end||!one||!three||!store||!body||
       OBJ_obj2nid(CMS_get0_type(cms))!=NID_pkcs7_signed||
       OBJ_obj2nid(CMS_get0_eContentType(cms))!=NID_pkcs7_data||
       CMS_is_detached(cms)!=0||sk_CMS_SignerInfo_num(CMS_get0_SignerInfos(cms))!=1||
       X509_STORE_add_cert(store,one)!=1||X509_STORE_add_cert(store,three)!=1||
       X509_STORE_set_purpose(store,X509_PURPOSE_ANY)!=1||
       CMS_verify(cms,NULL,store,NULL,body,CMS_BINARY)!=1) goto cleanup;
    signers=CMS_get0_signers(cms);
    if(sk_X509_num(signers)!=1)goto cleanup;
    X509 *leaf=sk_X509_value(signers,0);
    if(X509_check_ca(leaf)||!subject(leaf,NID_organizationName,"Apple Inc.")||
       !(subject(leaf,NID_commonName,"Apple iPhone OS Provisioning Profile Signing")||
         subject(leaf,NID_commonName,"Apple iPhone OS Provisioning Profile Signing G2")||
         subject(leaf,NID_commonName,"Apple Provisioning Profile Signing")))goto cleanup;
    char *buf=NULL; long len=BIO_get_mem_data(body,&buf);
    if(len>0 && (size_t)len<=cap){memcpy(out,buf,len);rc=(int)len;}
cleanup:
    sk_X509_free(signers); X509_free(one);X509_free(three);X509_STORE_free(store);
    BIO_free(body);CMS_ContentInfo_free(cms);return rc;
}
int rd_developer(const uint8_t *p,size_t n,const uint8_t *r,size_t rn,const uint8_t *w,size_t wn,
                 const char *team){
    X509 *root=cert(r,rn,root1),*issuer=cert(w,wn,wwdr),*leaf=cert(p,n,NULL);
    X509_STORE *store=X509_STORE_new(); X509_STORE_CTX *ctx=X509_STORE_CTX_new();
    STACK_OF(X509) *chain=sk_X509_new_null();
    int ok=team && strlen(team)==10 && root && issuer && leaf && store && ctx && chain &&
        !X509_check_ca(leaf)&&subject(leaf,NID_organizationalUnitName,team)&&
        X509_check_issued(issuer,leaf)==X509_V_OK &&
        (X509_get_extended_key_usage(leaf)&XKU_CODE_SIGN)!=0 &&
        X509_get_extended_key_usage(leaf)!=UINT32_MAX &&
        X509_STORE_add_cert(store,root)==1 && sk_X509_push(chain,issuer)>0 &&
        X509_STORE_CTX_init(ctx,store,leaf,chain)==1 && X509_verify_cert(ctx)==1;
    X509_STORE_CTX_free(ctx);X509_STORE_free(store);sk_X509_free(chain);
    X509_free(root);X509_free(issuer);X509_free(leaf);return ok;
}
