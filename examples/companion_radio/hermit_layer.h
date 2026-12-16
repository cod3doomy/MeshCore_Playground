#pragma once

/* Compiled only in envs with -D HERMIT_ENABLE (T-Deck companion envs).
 * Every other companion_radio variant builds byte-identical stock code. */
#ifdef HERMIT_ENABLE

/* Hermit secure-overlay integration for companion_radio (hermit repo:
 * doc/phase1-client-integration.md, D011). Thin layer between the phone's
 * chat text and the MeshCore packetizer:
 *
 *   TX: phone text -> hermit_session_encode -> <=160-char HERMIT1 wire strings
 *       (first frame sent immediately, siblings paced ~2 s apart by hermitPump)
 *   RX: "HERMIT1"-prefixed text -> hermit_session_decode -> plaintext shown
 *       with a lock prefix; fragments reassemble silently per the spec
 *
 * Stock behavior for unpaired contacts is untouched (dual-mode client).
 *
 * v1 key management is manual over the serial CLI (see MyMesh handleCommand):
 *   hermit pubkey                      print our X25519 static pub (hex)
 *   hermit pair <name> <64-hex-pub>    bind a Hermit session to a contact
 *   hermit unpair <name>               drop it
 *   hermit list / hermit save          inspect / persist (DataStore blob)
 *
 * Known v1 limits (documented, by design): pairing is manual; sessions
 * re-derive at boot so BOTH sides must re-pair after either reboots (counter
 * resync); blinding RNG in lib's legacy kdf backend is a constant stream.
 */

#include <stddef.h>
#include <stdint.h>

class DataStore;
class ContactInfo;
namespace mesh { class RNG; }

#define HERMIT_MAX_CONTACTS 8
#define HERMIT_WIRE_LEN 161   /* 160 chars + NUL, per frozen spec §3 */
#define HERMIT_MAX_FRAG 15    /* frozen spec §12 */
#define HERMIT_RX_TEXT_MAX 1200

/* Load (or create + persist) the key store. Call once from MyMesh::begin(). */
bool hermit_begin(DataStore* store, mesh::RNG* rng);

/* Our Hermit X25519 static public key as 64 lowercase hex chars (out >= 65). */
void hermit_get_pubkey_hex(char* out);

/* Pair/unpair/find by the CONTACT's MeshCore identity; the session keys come
 * from the peer's HERMIT static pub. Returns entry index, or -1. */
int  hermit_pair(const ContactInfo& contact, const uint8_t peer_hermit_pub[32]);
int  hermit_unpair(const ContactInfo& contact);
int  hermit_find(const ContactInfo& contact);

/* Compact human summary for the CLI (out is MyMesh's 166-byte reply_buf). */
int  hermit_list(char* out, size_t out_max);

/* Parse 64 lowercase/uppercase hex chars into a 32-byte key. */
bool hermit_hex_to_pub(const char* hex, uint8_t out[32]);

/* Persist the key store to the DataStore blob. */
bool hermit_save();

/* Encode `text` into n wire strings (flat array, stride HERMIT_WIRE_LEN).
 * Returns frame count 1..HERMIT_MAX_FRAG, or <0 if too long / error. */
int  hermit_encrypt(int idx, const char* text, char* wires_flat, int max_frames);

/* Decode one wire string. Returns 1 when a complete plaintext lands in
 * out_text (with the 🔒 prefix), 0 when the frame was consumed (fragment
 * part, control frame, or silent drop), -1 on misuse. */
int  hermit_decrypt(int idx, const char* wire, char* out_text, size_t out_max);

/* Paced sibling-frame queue (airtime discipline): queue frame `i>=1` of a
 * multi-frame message for release at due_ms (millis() timebase). */
void hermit_queue_frame(const ContactInfo& contact, const char* wire, uint32_t due_ms);

/* If a queued frame is due, copy its contact pub key + wire string out and
 * return 1 (caller sends it); else 0. Call from MyMesh::loop(). */
int  hermit_next_due(uint32_t now_ms, uint8_t contact_pub_out[32], char* wire_out);

#endif  // HERMIT_ENABLE
