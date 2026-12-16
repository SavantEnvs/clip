// Functional oracle for mayhem/test.sh: drives clip's public API through a real X server and
// prints what it gets back; test.sh diffs the output against mayhem/oracle_expected.txt.
//   clip_oracle <file.png>
#include "x11_peer.h"

#include <fstream>
#include <algorithm>
#include <iterator>

static void print_spec(const char* what, const clip::image_spec& s) {
  printf("%s: %lux%lu bpp=%lu bpr=%lu masks=%lx/%lx/%lx/%lx shifts=%lu/%lu/%lu/%lu\n", what,
         s.width, s.height, s.bits_per_pixel, s.bytes_per_row, s.red_mask, s.green_mask,
         s.blue_mask, s.alpha_mask, s.red_shift, s.green_shift, s.blue_shift, s.alpha_shift);
}

static void print_pixels(const char* what, const clip::image& img) {
  const clip::image_spec& s = img.spec();
  printf("%s:", what);
  for (unsigned long y = 0; y < s.height; ++y)
    for (unsigned long x = 0; x < s.width; ++x)
      printf(" %08x", *(const uint32_t*)(img.data() + y * s.bytes_per_row + x * 4));
  printf("\n");
}

int main(int argc, char** argv) {
  if (argc < 2) { fprintf(stderr, "usage: %s file.png\n", argv[0]); return 2; }
  peer::Peer* p = new peer::Peer();

  // 1. Our own text round trip.
  std::string s;
  printf("set_text: %d\n", clip::set_text("hello clip"));
  printf("get_text: %d '%s'\n", clip::get_text(s), s.c_str());

  // 2. A foreign owner (the peer) offers UTF8_STRING text, sent with INCR in 3-byte chunks.
  {
    peer::Plan pl;
    xcb_atom_t t[2] = {p->TARGETS, peer::intern(p->c, "UTF8_STRING")};
    pl.targets.assign((const uint8_t*)t, (const uint8_t*)t + sizeof t);
    const char* txt = "foreign text over INCR";
    pl.payload.assign(txt, txt + strlen(txt));
    pl.incr = true;
    pl.incr_chunk = 3;
    pl.incr_hint = 4;
    p->own(pl);
    s.clear();
    printf("has text: %d\n", clip::has(clip::text_format()));
    printf("has image: %d\n", clip::has(clip::image_format()));
    printf("foreign get_text: %d '%s'\n", clip::get_text(s), s.c_str());
  }

  // 3. A foreign owner offers a PNG file; clip decodes it.
  {
    std::ifstream f(argv[1], std::ios::binary);
    std::vector<uint8_t> png((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    peer::Plan pl;
    xcb_atom_t t[2] = {p->TARGETS, p->PNG};
    pl.targets.assign((const uint8_t*)t, (const uint8_t*)t + sizeof t);
    pl.payload = png;
    p->own(pl);
    clip::image_spec spec;
    printf("has image: %d\n", clip::has(clip::image_format()));
    printf("foreign get_image_spec: %d\n", clip::get_image_spec(spec));
    print_spec("foreign spec", spec);
    clip::image img;
    printf("foreign get_image: %d\n", clip::get_image(img));
    if (img.is_valid()) print_pixels("foreign pixels", img);
  }

  // 4. We copy a 3x2 image; the peer pastes it as image/png; we paste it back ourselves.
  {
    uint32_t px[] = {0xffff0000, 0xff00ff00, 0xff0000ff, 0x7fff0000, 0x7f00ff00, 0x7f0000ff};
    clip::image_spec spec;
    spec.width = 3; spec.height = 2; spec.bits_per_pixel = 32; spec.bytes_per_row = 12;
    spec.red_mask = 0xff; spec.green_mask = 0xff00; spec.blue_mask = 0xff0000;
    spec.alpha_mask = 0xff000000;
    spec.red_shift = 0; spec.green_shift = 8; spec.blue_shift = 16; spec.alpha_shift = 24;
    printf("set_image: %d\n", clip::set_image(clip::image(px, spec)));
    std::vector<uint8_t> out;
    printf("peer TARGETS: %d (%zu atoms, png listed: %d)\n", p->request(p->TARGETS, out),
           out.size() / 4,
           (int)(std::find((const xcb_atom_t*)out.data(),
                           (const xcb_atom_t*)(out.data() + out.size()), p->PNG) !=
                 (const xcb_atom_t*)(out.data() + out.size())));
    bool ok = p->request(p->PNG, out);
    printf("peer image/png: %d signature:", ok);
    for (size_t i = 0; i < 8 && i < out.size(); ++i) printf(" %02x", out[i]);
    printf("\n");
    clip::image back;
    printf("get_image: %d\n", clip::get_image(back));
    print_spec("own spec", back.spec());
    print_pixels("own pixels", back);

    // 5. The PNG the peer received, offered back by the peer, decodes to the same pixels.
    peer::Plan pl;
    xcb_atom_t t[2] = {p->TARGETS, p->PNG};
    pl.targets.assign((const uint8_t*)t, (const uint8_t*)t + sizeof t);
    pl.payload = out;
    p->own(pl);
    clip::image rt;
    printf("roundtrip get_image: %d\n", clip::get_image(rt));
    if (rt.is_valid()) print_pixels("roundtrip pixels", rt);
  }
  printf("clear: %d\n", clip::clear());
  return 0;
}
