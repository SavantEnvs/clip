// clip-get-text: read text and a custom format from a foreign X11 CLIPBOARD owner.
//
// The input decides everything the owner answers: the TARGETS atom list (and its format), the
// reply type/format, whether the data comes in one property or with the INCR protocol (chunk
// size, announced size), and whether later requests see longer data. clip parses all of it in
// clip_x11.cpp (is_convertible's TARGETS scan, handle_selection_notify_event,
// handle_property_notify_event / INCR reassembly, get_data's NUL termination) and clip.cpp
// (get_text).
//
// Input layout:
//   byte 0  flags: bit0 INCR, bits1-2 TARGETS format, bits3-4 payload format,
//                  bit5 reply type STRING instead of the requested atom, bit6 grow per request
//   byte 1  INCR chunk size  ((b+1)*4 bytes)
//   byte 2  INCR announced size = payload size - b (a lower bound, as ICCCM allows)
//   byte 3  number of TARGETS entries
//   then 4 bytes per TARGETS entry: if the top bit of the first byte is set, the low bits of the
//   second byte pick a well-known atom (table below), else the 4 bytes are the raw atom value
//   rest    the payload
#include "x11_peer.h"

static peer::Peer* g_peer;
static clip::format g_custom;
static std::vector<xcb_atom_t> g_known;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  g_peer = new peer::Peer();
  g_custom = clip::register_format("application/x-clip-fuzz");
  const char* names[] = {"TARGETS", "UTF8_STRING", "STRING", "TEXT", "text/plain;charset=utf-8",
                         "text/plain", "application/x-clip-fuzz", "image/png", "INCR", "ATOM"};
  for (const char* n : names) g_known.push_back(peer::intern(g_peer->c, n));
  return 0;
}

static const uint8_t kFormats[4] = {8, 16, 32, 8};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return -1;
  peer::Plan p;
  uint8_t flags = data[0];
  p.incr = flags & 1;
  p.targets_format = kFormats[(flags >> 1) & 3];
  p.payload_format = kFormats[(flags >> 3) & 3];
  if (flags & 0x20) p.payload_type = XCB_ATOM_STRING;
  p.grow = flags & 0x40;
  p.incr_chunk = ((size_t)data[1] + 1) * 4;
  uint8_t hint_delta = data[2];
  size_t ntargets = data[3];
  data += 4;
  size -= 4;
  std::vector<xcb_atom_t> targets;
  for (size_t i = 0; i < ntargets && size >= 4; ++i, data += 4, size -= 4) {
    xcb_atom_t a;
    if (data[0] & 0x80)
      a = g_known[data[1] % g_known.size()];
    else
      memcpy(&a, data, 4);
    targets.push_back(a);
  }
  p.targets.assign((const uint8_t*)targets.data(),
                   (const uint8_t*)(targets.data() + targets.size()));
  // Without INCR one ChangeProperty request must carry the whole property.
  if (!p.incr && size > g_peer->max_property_bytes()) return -1;
  p.payload.assign(data, data + size);
  p.incr_hint = size > hint_delta ? size - hint_delta : 0;
  g_peer->own(p);

  clip::has(clip::text_format());
  std::string text;
  if (clip::get_text(text)) {
    volatile size_t n = strlen(text.c_str());
    (void)n;
  }
  {
    clip::lock l;
    if (l.locked() && l.is_convertible(g_custom)) {
      size_t len = l.get_data_length(g_custom);
      if (len > 0 && len <= (1u << 24)) {
        std::vector<char> buf(len);
        l.get_data(g_custom, buf.data(), len);
      }
    }
  }
  return 0;
}
