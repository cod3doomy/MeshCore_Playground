/* Compiled only in envs with -D HERMIT_ENABLE (T-Deck companion envs).
 * In every other variant this is an empty translation unit. */
#ifdef HERMIT_ENABLE

#include "hermit_layer.h"

#include <Arduino.h>
#include <string.h>
#include <stdio.h>

#include <Mesh.h>                  // mesh::RNG
#include <helpers/ContactInfo.h>   // ContactInfo (mesh::Identity id)
#include "DataStore.h"

extern "C" {
#include "hermit/hermit.h"
#include "hermit/kdf.h"
}

/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t used;
    uint8_t contact_pub[32];       /* MeshCore identity — for matching */
    uint8_t peer_hermit_pub[32];   /* Hermit static pub — for crypto */
    hermit_session sess;           /* tx+rx keys, replay window, reassembly */
} hermit_entry;

typedef struct {
    uint8_t used;
    uint8_t contact_pub[32];
    uint32_t due_ms;
    char wire[HERMIT_WIRE_LEN];
} hermit_pending;

#define HERMIT_PENDING_MAX 12
#define HERMIT_BLOB_MAGIC 0x48534B31 /* "H1KS" little-endian */

static DataStore* g_store;
static mesh::RNG* g_rng;
static uint8_t g_own_priv[32], g_own_pub[32];
static hermit_entry g_entries[HERMIT_MAX_CONTACTS];
static hermit_pending g_pending[HERMIT_PENDING_MAX];

/* ------------------------------------------------------------------ */

static int rng_adapter(void* ctx, uint8_t* out, size_t n)
{
    ((mesh::RNG*)ctx)->random(out, n);
    return 0;
}

static void to_hex_lower(const uint8_t* in, size_t n, char* out)
{
    static const char* H = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = H[in[i] >> 4];
        out[i * 2 + 1] = H[in[i] & 15];
    }
    out[n * 2] = 0;
}

bool hermit_hex_to_pub(const char* hex, uint8_t out[32])
{
    for (int i = 0; i < 32; i++) {
        unsigned v = 0;
        for (int k = 0; k < 2; k++) {
            char c = hex[i * 2 + k];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
            else return false;
        }
        out[i] = (uint8_t)v;
    }
    return hex[64] == 0;
}

/* Initial session nonce, agreed without a handshake: both sides compute
 * prefix(lower static pub) || prefix(higher static pub) || u32-le(1).
 * The HKDF salt needs agreement, not secrecy — see integration plan §3. */
static void initial_session_nonce(const uint8_t own_pub[32], const uint8_t peer_pub[32],
                                  uint8_t nonce_out[12])
{
    uint8_t po[4], pp[4];
    hermit_kdf_sender_prefix(own_pub, po);
    hermit_kdf_sender_prefix(peer_pub, pp);
    if (memcmp(own_pub, peer_pub, 32) <= 0) {
        memcpy(nonce_out, po, 4); memcpy(nonce_out + 4, pp, 4);
    } else {
        memcpy(nonce_out, pp, 4); memcpy(nonce_out + 4, po, 4);
    }
    nonce_out[8] = 1; nonce_out[9] = nonce_out[10] = nonce_out[11] = 0;
}

static void entry_init_session(hermit_entry* e)
{
    uint8_t nonce[12];
    initial_session_nonce(g_own_pub, e->peer_hermit_pub, nonce);
    hermit_session_init(&e->sess, g_own_priv, g_own_pub, e->peer_hermit_pub, nonce);
}

/* ------------------------------------------------------------------ */

bool hermit_begin(DataStore* store, mesh::RNG* rng)
{
    g_store = store;
    g_rng = rng;
    memset(g_entries, 0, sizeof g_entries);
    memset(g_pending, 0, sizeof g_pending);

    /* DataStore blob constraints: values <= 255 bytes (uint8_t length) and keys
     * compared by 8-byte prefix only. So identity and each registry slot get
     * their own small blob with a 3-byte key ("hid", "hs0".."hs7"). */
    store->deleteBlobByKey((const uint8_t*)"hermit1", 7); /* legacy single-blob garbage, if any */

    struct { uint32_t magic; uint8_t priv[32], pub[32]; } idb;
    int n = store->getBlobByKey((const uint8_t*)"hid", 3, (uint8_t*)&idb);
    if (n == (int)sizeof idb && idb.magic == HERMIT_BLOB_MAGIC) {
        memcpy(g_own_priv, idb.priv, 32);
        memcpy(g_own_pub, idb.pub, 32);
        struct { uint8_t magic, contact_pub[32], peer_pub[32]; } sb;
        for (int i = 0; i < HERMIT_MAX_CONTACTS; i++) {
            char k[6];
            snprintf(k, sizeof k, "hs%d", i);
            int m = store->getBlobByKey((const uint8_t*)k, 3, (uint8_t*)&sb);
            if (m == (int)sizeof sb && sb.magic == 0x48) {
                g_entries[i].used = 1;
                memcpy(g_entries[i].contact_pub, sb.contact_pub, 32);
                memcpy(g_entries[i].peer_hermit_pub, sb.peer_pub, 32);
                entry_init_session(&g_entries[i]); /* re-derived; re-pair after peer reboot (v1) */
            }
        }
        return true;
    }
    /* first boot: mint a Hermit identity and persist it */
    if (hermit_kdf_x25519_keypair(rng_adapter, g_rng, g_own_priv, g_own_pub) != 0)
        return false;
    return hermit_save();
}

bool hermit_save()
{
    struct { uint32_t magic; uint8_t priv[32], pub[32]; } idb;
    idb.magic = HERMIT_BLOB_MAGIC;
    memcpy(idb.priv, g_own_priv, 32);
    memcpy(idb.pub, g_own_pub, 32);
    if (!g_store->putBlobByKey((const uint8_t*)"hid", 3, (const uint8_t*)&idb, (uint8_t)sizeof idb))
        return false;
    struct { uint8_t magic, contact_pub[32], peer_pub[32]; } sb;
    for (int i = 0; i < HERMIT_MAX_CONTACTS; i++) {
        char k[6];
        snprintf(k, sizeof k, "hs%d", i);
        memset(&sb, 0, sizeof sb);
        if (g_entries[i].used) {
            sb.magic = 0x48;
            memcpy(sb.contact_pub, g_entries[i].contact_pub, 32);
            memcpy(sb.peer_pub, g_entries[i].peer_hermit_pub, 32);
        }
        if (!g_store->putBlobByKey((const uint8_t*)k, 3, (const uint8_t*)&sb, (uint8_t)sizeof sb))
            return false;
    }
    return true;
}

void hermit_get_pubkey_hex(char* out) { to_hex_lower(g_own_pub, 32, out); }

int hermit_find(const ContactInfo& contact)
{
    for (int i = 0; i < HERMIT_MAX_CONTACTS; i++)
        if (g_entries[i].used &&
            memcmp(g_entries[i].contact_pub, contact.id.pub_key, 32) == 0)
            return i;
    return -1;
}

int hermit_pair(const ContactInfo& contact, const uint8_t peer_hermit_pub[32])
{
    int idx = hermit_find(contact);
    if (idx < 0) {
        for (int i = 0; i < HERMIT_MAX_CONTACTS; i++)
            if (!g_entries[i].used) { idx = i; break; }
        if (idx < 0) return -1; /* table full */
    }
    hermit_entry* e = &g_entries[idx];
    e->used = 1;
    memcpy(e->contact_pub, contact.id.pub_key, 32);
    memcpy(e->peer_hermit_pub, peer_hermit_pub, 32);
    entry_init_session(e);
    return idx;
}

int hermit_unpair(const ContactInfo& contact)
{
    int idx = hermit_find(contact);
    if (idx < 0) return -1;
    memset(&g_entries[idx], 0, sizeof(hermit_entry));
    return 0;
}

int hermit_list(char* out, size_t out_max)
{
    int n = 0;
    for (int i = 0; i < HERMIT_MAX_CONTACTS; i++) if (g_entries[i].used) n++;
    return snprintf(out, out_max, "hermit: %d/%d paired (pubkey cmd shows ours)", n, HERMIT_MAX_CONTACTS);
}

/* ------------------------------------------------------------------ */

int hermit_encrypt(int idx, const char* text, char* wires_flat, int max_frames)
{
    if (idx < 0 || idx >= HERMIT_MAX_CONTACTS || !g_entries[idx].used) return -1;
    if (max_frames > HERMIT_MAX_FRAG) max_frames = HERMIT_MAX_FRAG;
    return hermit_session_encode(&g_entries[idx].sess, (const uint8_t*)text, strlen(text),
                                 rng_adapter, g_rng, wires_flat, max_frames);
}

int hermit_decrypt(int idx, const char* wire, char* out_text, size_t out_max)
{
    if (idx < 0 || idx >= HERMIT_MAX_CONTACTS || !g_entries[idx].used) return -1;
    static uint8_t back[HERMIT_RX_TEXT_MAX];
    size_t back_len = 0;
    hermit_rx_result r = hermit_session_decode(&g_entries[idx].sess, wire, strlen(wire),
                                               millis(), back, sizeof back - 4, &back_len);
    if (r != HERMIT_RX_MESSAGE) return 0; /* part / control / drop: consumed silently */
    if (back_len > out_max - 5) back_len = out_max - 5;
    memcpy(out_text, "\xF0\x9F\x94\x92 ", 4); /* 🔒 + space */
    memcpy(out_text + 4, back, back_len);
    out_text[4 + back_len] = 0;
    return 1;
}

/* ------------------------------------------------------------------ */

void hermit_queue_frame(const ContactInfo& contact, const char* wire, uint32_t due_ms)
{
    for (int i = 0; i < HERMIT_PENDING_MAX; i++) {
        if (!g_pending[i].used) {
            g_pending[i].used = 1;
            memcpy(g_pending[i].contact_pub, contact.id.pub_key, 32);
            g_pending[i].due_ms = due_ms;
            strncpy(g_pending[i].wire, wire, HERMIT_WIRE_LEN - 1);
            g_pending[i].wire[HERMIT_WIRE_LEN - 1] = 0;
            return;
        }
    }
    /* queue full: frame dropped — v1 accepted (message shows as partial on
     * the far side; the pacing FIFO is 12 deep, well past §12's 15-frame max
     * split when combined with the immediately-sent first frame). */
}

int hermit_next_due(uint32_t now_ms, uint8_t contact_pub_out[32], char* wire_out)
{
    for (int i = 0; i < HERMIT_PENDING_MAX; i++) {
        if (g_pending[i].used && (int32_t)(now_ms - g_pending[i].due_ms) >= 0) {
            memcpy(contact_pub_out, g_pending[i].contact_pub, 32);
            strcpy(wire_out, g_pending[i].wire);
            g_pending[i].used = 0;
            return 1;
        }
    }
    return 0;
}

#endif  // HERMIT_ENABLE
