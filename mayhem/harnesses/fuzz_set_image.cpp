// clip-set-image: build a clip::image from caller pixels, copy it to the clipboard, and let a
// foreign X11 client paste it as image/png.
//
// The input is an image_spec (size, 24/32 bpp, row padding, channel masks and shifts) plus the
// pixels. clip::image wraps and copies them (image.cpp copy_image/required_data_size),
// clip::set_image takes CLIPBOARD, and the peer's TARGETS + image/png requests make clip encode
// the image on demand (clip_x11_png.h write_png) and serve it (handle_selection_request_event).
//
// Input layout: width-1 (byte), height-1 (byte), byte 2 bit0 = 24bpp else 32bpp,
// bits1-3 = extra 4-byte words per row, 16 bytes masks (r,g,b,a little endian), 4 bytes shifts, pixels.
#include "x11_peer.h"

static peer::Peer* g_peer;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  g_peer = new peer::Peer();
  return 0;
}

static uint32_t rd32(const uint8_t* p) {
  return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 23) return -1;
  clip::image_spec spec;
  spec.width = 1 + data[0] % 64;
  spec.height = 1 + data[1] % 64;
  spec.bits_per_pixel = (data[2] & 1) ? 24 : 32;
  // Row padding in whole 32-bit words, as real callers lay out pixel rows.
  spec.bytes_per_row = spec.width * (spec.bits_per_pixel / 8) + ((data[2] >> 1) & 7) * 4;
  spec.red_mask = rd32(data + 3);
  spec.green_mask = rd32(data + 7);
  spec.blue_mask = rd32(data + 11);
  spec.alpha_mask = rd32(data + 15);
  // A shift moves a channel within a 32-bit pixel: 0..31 (clip.h image_spec).
  spec.red_shift = data[19] & 31;
  spec.green_shift = data[20] & 31;
  spec.blue_shift = data[21] & 31;
  spec.alpha_shift = data[22] & 31;
  data += 23;
  size -= 23;

  // The caller's buffer holds spec.required_data_size() bytes (clip.h: the size clip reads).
  size_t n = spec.required_data_size();
  char* pixels = new char[n];
  for (size_t i = 0; i < n; ++i) pixels[i] = size ? data[i % size] : 0;

  {
    clip::image img(pixels, spec);
    clip::image copy(img);
    clip::set_image(copy);
  }
  delete[] pixels;

  std::vector<uint8_t> out;
  g_peer->request(g_peer->TARGETS, out);
  g_peer->request(g_peer->PNG, out);

  clip::image back;
  clip::get_image(back);
  return 0;
}
