/* SPDX-License-Identifier: GPL-3.0-only */
/* DeepSystemGuard stage 1: read-only CoreOS laboratory integrity checks.
 * No PS3 privilege, live hardware access, firmware parsing or writes.
 * SyscallGuard and BootGuard are not implemented in this revision.
 * A matching digest is not proof of authenticity or hardware safety. */
#include "../guardian.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if CS3_FIRMWARE_WRITE_ALLOWED != 0 || CS3_FIRMWARE_INSTALL_ALLOWED != 0
#error "Laboratory firmware locks must remain enabled"
#endif

#define DSG_DIGEST_SIZE 32u
#define DSG_MAX_COMPONENTS 64u
#define DSG_MAX_COMPONENT_BYTES (64u * 1024u * 1024u)

typedef struct {
    uint32_t h[8];
    unsigned char block[64];
    size_t used;
    uint64_t bytes;
} dsg_sha256_ctx;

static uint32_t dsg_rotr(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static void dsg_sha_block(dsg_sha256_ctx *ctx, const unsigned char *p)
{
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64], a,b,c,d,e,f,g,h, s0,s1,t1,t2;
    unsigned i;
    for (i=0; i<16u; ++i) {
        unsigned j=4u*i;
        w[i]=((uint32_t)p[j]<<24)|((uint32_t)p[j+1u]<<16)|
             ((uint32_t)p[j+2u]<<8)|(uint32_t)p[j+3u];
    }
    for (i=16; i<64u; ++i) {
        s0=dsg_rotr(w[i-15u],7)^dsg_rotr(w[i-15u],18)^(w[i-15u]>>3);
        s1=dsg_rotr(w[i-2u],17)^dsg_rotr(w[i-2u],19)^(w[i-2u]>>10);
        w[i]=w[i-16u]+s0+w[i-7u]+s1;
    }
    a=ctx->h[0]; b=ctx->h[1]; c=ctx->h[2]; d=ctx->h[3];
    e=ctx->h[4]; f=ctx->h[5]; g=ctx->h[6]; h=ctx->h[7];
    for (i=0; i<64u; ++i) {
        s1=dsg_rotr(e,6)^dsg_rotr(e,11)^dsg_rotr(e,25);
        t1=h+s1+((e&f)^((~e)&g))+k[i]+w[i];
        s0=dsg_rotr(a,2)^dsg_rotr(a,13)^dsg_rotr(a,22);
        t2=s0+((a&b)^(a&c)^(b&c));
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->h[0]+=a; ctx->h[1]+=b; ctx->h[2]+=c; ctx->h[3]+=d;
    ctx->h[4]+=e; ctx->h[5]+=f; ctx->h[6]+=g; ctx->h[7]+=h;
}

/* Public API: input must point to at least len readable bytes.
 * All supplied buffers must remain stable for the duration of the call. */
int dsg_sha256(const unsigned char *data, size_t len,
               unsigned char out[DSG_DIGEST_SIZE]);
int dsg_sha256(const unsigned char *data, size_t len,
               unsigned char out[DSG_DIGEST_SIZE])
{
    dsg_sha256_ctx ctx={{0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u},
                       {0},0,0};
    uint64_t bits;
    unsigned i;
    size_t offset=0;
    if (!out || (!data && len!=0u) || len>DSG_MAX_COMPONENT_BYTES) return 0;
    ctx.bytes=(uint64_t)len;
    while (len-offset>=64u) {
        dsg_sha_block(&ctx,data+offset);
        offset+=64u;
    }
    ctx.used=len-offset;
    if (ctx.used) memcpy(ctx.block,data+offset,ctx.used);
    ctx.block[ctx.used++]=0x80u;
    if (ctx.used>56u) {
        memset(ctx.block+ctx.used,0,64u-ctx.used);
        dsg_sha_block(&ctx,ctx.block);
        ctx.used=0;
    }
    memset(ctx.block+ctx.used,0,56u-ctx.used);
    bits=ctx.bytes*UINT64_C(8);
    for (i=0;i<8u;++i) ctx.block[63u-i]=(unsigned char)(bits>>(8u*i));
    dsg_sha_block(&ctx,ctx.block);
    for (i=0;i<8u;++i) {
        out[4u*i]=(unsigned char)(ctx.h[i]>>24);
        out[4u*i+1u]=(unsigned char)(ctx.h[i]>>16);
        out[4u*i+2u]=(unsigned char)(ctx.h[i]>>8);
        out[4u*i+3u]=(unsigned char)ctx.h[i];
    }
    return 1;
}

/* IDs are laboratory manifest identifiers, not PS3 paths or offsets. */
typedef struct {
    uint32_t id;
    size_t size;
    unsigned char sha256[DSG_DIGEST_SIZE];
} dsg_reference;

typedef struct {
    uint32_t id;
    const unsigned char *bytes;
    size_t size;
} dsg_component;

typedef enum {
    DSG_OK=0, DSG_INVALID, DSG_UNTRUSTED, DSG_MISSING,
    DSG_UNKNOWN, DSG_DUPLICATE, DSG_SIZE, DSG_HASH
} dsg_reason;

typedef struct {
    cs3_state state;
    dsg_reason reason;
    uint32_t component_id;
} dsg_report;

static dsg_report dsg_result(cs3_state state,dsg_reason reason,uint32_t id)
{
    dsg_report r={state,reason,id};
    return r;
}

/* Trust/review flags are external laboratory evidence, not authentication.
 * The caller must enumerate every component in the isolated snapshot. */
dsg_report dsg_coreos_check(const dsg_reference *ref,size_t nref,
                            const dsg_component *actual,size_t nactual,
                            cs3_result trusted,cs3_result reviewed);

dsg_report dsg_coreos_check(const dsg_reference *ref,size_t nref,
                            const dsg_component *actual,size_t nactual,
                            cs3_result trusted,cs3_result reviewed)
{
    size_t i,j;
    unsigned char seen[DSG_MAX_COMPONENTS]={0};
    unsigned char hash[DSG_DIGEST_SIZE];
    if (trusted!=CS3_PASS || reviewed!=CS3_PASS)
        return dsg_result(CS3_LOCKED,DSG_UNTRUSTED,0);
    if (!ref || nref==0u || nref>DSG_MAX_COMPONENTS ||
        nactual>DSG_MAX_COMPONENTS || (!actual && nactual))
        return dsg_result(CS3_LOCKED,DSG_INVALID,0);
    for (i=0;i<nref;++i) {
        if (!ref[i].id || !ref[i].size || ref[i].size>DSG_MAX_COMPONENT_BYTES)
            return dsg_result(CS3_LOCKED,DSG_INVALID,ref[i].id);
        for (j=0;j<i;++j) if (ref[j].id==ref[i].id)
            return dsg_result(CS3_LOCKED,DSG_DUPLICATE,ref[i].id);
    }
    for (i=0;i<nactual;++i) {
        for (j=0;j<nref;++j) if (actual[i].id==ref[j].id) break;
        if (j==nref) return dsg_result(CS3_SAFE_MODE,DSG_UNKNOWN,actual[i].id);
        if (seen[j]) return dsg_result(CS3_SAFE_MODE,DSG_DUPLICATE,actual[i].id);
        seen[j]=1u;
        if (actual[i].size!=ref[j].size)
            return dsg_result(CS3_SAFE_MODE,DSG_SIZE,actual[i].id);
        if (!actual[i].bytes || !dsg_sha256(actual[i].bytes,actual[i].size,hash))
            return dsg_result(CS3_SAFE_MODE,DSG_INVALID,actual[i].id);
        if (memcmp(hash,ref[j].sha256,DSG_DIGEST_SIZE)!=0)
            return dsg_result(CS3_SAFE_MODE,DSG_HASH,actual[i].id);
    }
    for (i=0;i<nref;++i) if (!seen[i])
        return dsg_result(CS3_SAFE_MODE,DSG_MISSING,ref[i].id);
    return dsg_result(CS3_LAB_PASS,DSG_OK,0);
}

int dsg_firmware_write_allowed(void);
int dsg_firmware_write_allowed(void) { return 0; }

#ifdef CS3_DEEP_SYSTEM_GUARD_SELFTEST
#include <stdio.h>
#include <stdlib.h>
static unsigned long checks;
static void expect(int ok)
{
    ++checks;
    if (!ok) { fprintf(stderr,"FAIL: DSG assertion %lu\n",checks); exit(EXIT_FAILURE); }
}
static void vector(const unsigned char *data,size_t n,const char *hex)
{
    unsigned char out[32];
    char text[65];
    unsigned i;
    expect(dsg_sha256(data,n,out));
    for (i=0;i<32u;++i) {
        static const char digits[]="0123456789abcdef";
        text[2u*i]=digits[out[i]>>4]; text[2u*i+1u]=digits[out[i]&15u];
    }
    text[64]='\0';
    expect(strcmp(text,hex)==0);
}
int main(void)
{
    unsigned char a[128],b[128],out[32];
    dsg_reference ref[2]={{1u,128u,{0}},{2u,128u,{0}}};
    dsg_component actual[2]={{1u,a,128u},{2u,b,128u}};
    dsg_report r;
    unsigned i,j;
    vector(NULL,0,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    vector((const unsigned char *)"abc",3,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    vector((const unsigned char *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",56,
           "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    expect(!dsg_sha256(NULL,1,out)); expect(!dsg_sha256(a,sizeof a,NULL));
    expect(!dsg_sha256(a,(size_t)DSG_MAX_COMPONENT_BYTES+1u,out));
    for(i=0;i<sizeof a;++i){ a[i]=(unsigned char)i; b[i]=(unsigned char)(255u-i); }
    expect(dsg_sha256(a,sizeof a,ref[0].sha256));
    expect(dsg_sha256(b,sizeof b,ref[1].sha256));
    r=dsg_coreos_check(ref,2,actual,2,CS3_PASS,CS3_PASS);
    expect(r.state==CS3_LAB_PASS && r.reason==DSG_OK);
    for(i=0;i<sizeof a;++i) for(j=0;j<8u;++j) {
        a[i]^=(unsigned char)(1u<<j);
        r=dsg_coreos_check(ref,2,actual,2,CS3_PASS,CS3_PASS);
        expect(r.state==CS3_SAFE_MODE && r.reason==DSG_HASH && r.component_id==1u);
        a[i]^=(unsigned char)(1u<<j);
    }
    for(i=0;i<sizeof b;++i) for(j=0;j<8u;++j) {
        b[i]^=(unsigned char)(1u<<j);
        r=dsg_coreos_check(ref,2,actual,2,CS3_PASS,CS3_PASS);
        expect(r.state==CS3_SAFE_MODE && r.reason==DSG_HASH && r.component_id==2u);
        b[i]^=(unsigned char)(1u<<j);
    }
    for(i=0;i<256u;++i) {
        expect(dsg_coreos_check(ref,2,actual,2,(cs3_result)i,CS3_PASS).state==(i==CS3_PASS?CS3_LAB_PASS:CS3_LOCKED));
        expect(dsg_coreos_check(ref,2,actual,2,CS3_PASS,(cs3_result)i).state==(i==CS3_PASS?CS3_LAB_PASS:CS3_LOCKED));
    }
    for(i=0;i<256u;++i) {
        actual[0].size=i;
        r=dsg_coreos_check(ref,2,actual,2,CS3_PASS,CS3_PASS);
        expect(r.state==(i==128u?CS3_LAB_PASS:CS3_SAFE_MODE));
        expect(r.reason==(i==128u?DSG_OK:DSG_SIZE));
    }
    actual[0].size=128u;
    expect(dsg_coreos_check(ref,2,actual,1,CS3_PASS,CS3_PASS).reason==DSG_MISSING);
    expect(dsg_coreos_check(ref,2,NULL,0,CS3_PASS,CS3_PASS).reason==DSG_MISSING);
    expect(dsg_coreos_check(ref,2,NULL,1,CS3_PASS,CS3_PASS).reason==DSG_INVALID);
    expect(dsg_coreos_check(NULL,2,actual,2,CS3_PASS,CS3_PASS).reason==DSG_INVALID);
    expect(dsg_coreos_check(ref,0,actual,2,CS3_PASS,CS3_PASS).reason==DSG_INVALID);
    expect(dsg_coreos_check(ref,65,actual,2,CS3_PASS,CS3_PASS).reason==DSG_INVALID);
    expect(dsg_coreos_check(ref,2,actual,65,CS3_PASS,CS3_PASS).reason==DSG_INVALID);
    actual[1].id=1u;
    expect(dsg_coreos_check(ref,2,actual,2,CS3_PASS,CS3_PASS).reason==DSG_DUPLICATE);
    actual[1].id=3u;
    expect(dsg_coreos_check(ref,2,actual,2,CS3_PASS,CS3_PASS).reason==DSG_UNKNOWN);
    actual[1].id=2u; actual[1].bytes=NULL;
    expect(dsg_coreos_check(ref,2,actual,2,CS3_PASS,CS3_PASS).reason==DSG_INVALID);
    actual[1].bytes=b;
    ref[1].id=1u;
    expect(dsg_coreos_check(ref,2,actual,2,CS3_PASS,CS3_PASS).reason==DSG_DUPLICATE);
    ref[1].id=2u; ref[1].size=0u;
    expect(dsg_coreos_check(ref,2,actual,2,CS3_PASS,CS3_PASS).reason==DSG_INVALID);
    ref[1].size=128u;
    expect(dsg_coreos_check(ref,2,actual,2,CS3_PASS,CS3_PASS).state==CS3_LAB_PASS);
    expect(dsg_firmware_write_allowed()==0);
    printf("PASS: %lu CoreOS laboratory assertions\n",checks);
    return EXIT_SUCCESS;
}
#endif
