// Shared helpers for the clip fuzz harnesses and the test oracle.
//
// clip's Linux backend (clip_x11.cpp) talks to an X server. The data it parses (PNG bytes, text and
// custom-format bytes, TARGETS atom lists, INCR chunks) comes from ANOTHER X client: the selection
// owner when we paste, the requestor when we copy. So the harnesses:
//   1. start a private Xvfb once per process (unless $DISPLAY already reaches a server), and
//   2. open a second, raw xcb connection ("the peer") that plays the other X client: it owns
//      CLIPBOARD and serves fuzzer-chosen replies, or requests clip's data.
// Everything the harness feeds clip goes through the real X protocol and clip's public clip.h API.
//
// State kept across inputs on purpose (an X server per input would dominate exec time): the Xvfb server,
// the peer's xcb connection, window and interned atoms, its detached event thread, clip's own X11
// manager, and the custom format clip-get-text registers once. None of it carries input data into the
// next input: Peer::own() replaces the plan and resets the request counter and INCR state, then
// re-takes CLIPBOARD from clip, and clip::set_image() takes it back with fresh data on every
// clip-set-image input. So each input's result depends only on that input.
#pragma once

#include "clip.h"

#include <xcb/xcb.h>

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <mutex>
#include <signal.h>
#include <string>
#include <sys/prctl.h>
#include <sys/types.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace peer {

// Start a private Xvfb unless $DISPLAY already reaches an X server. Xvfb picks a free display
// number itself (-displayfd), so parallel fuzzer processes never collide; it dies with us
// (PR_SET_PDEATHSIG).
inline void ensure_x_server() {
  static bool done = false;
  if (done) return;
  done = true;

  const char* d = getenv("DISPLAY");
  if (d && *d) {
    xcb_connection_t* c = xcb_connect(nullptr, nullptr);
    bool ok = !xcb_connection_has_error(c);
    xcb_disconnect(c);
    if (ok) return;
  }

  int fds[2];
  if (pipe(fds) != 0) { perror("pipe"); abort(); }
  pid_t parent = getpid();
  pid_t pid = fork();
  if (pid < 0) { perror("fork"); abort(); }
  if (pid == 0) {
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (getppid() != parent) _exit(1);
    close(fds[0]);
    int nul = open("/dev/null", O_RDWR);
    if (nul >= 0) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }
    char fdbuf[16];
    snprintf(fdbuf, sizeof fdbuf, "%d", fds[1]);
    execlp("Xvfb", "Xvfb", "-displayfd", fdbuf, "-screen", "0", "64x64x24",
           "-nolisten", "tcp", "-noreset", (char*)nullptr);
    _exit(127);
  }
  close(fds[1]);
  std::string num;
  char ch;
  while (read(fds[0], &ch, 1) == 1 && ch != '\n') num += ch;
  close(fds[0]);
  if (num.empty()) {
    fprintf(stderr, "x11_peer: could not start Xvfb (is it installed?)\n");
    abort();
  }
  setenv("DISPLAY", (":" + num).c_str(), 1);
}

inline xcb_atom_t intern(xcb_connection_t* c, const char* name) {
  xcb_intern_atom_reply_t* r =
    xcb_intern_atom_reply(c, xcb_intern_atom(c, 0, strlen(name), name), nullptr);
  xcb_atom_t a = r ? r->atom : XCB_ATOM_NONE;
  free(r);
  return a;
}

// What the peer answers when it owns CLIPBOARD and someone (clip) sends a SelectionRequest.
struct Plan {
  // Reply to TARGETS: raw bytes stored as type ATOM with this format (8/16/32).
  std::vector<uint8_t> targets;
  uint8_t targets_format = 32;
  // Reply to every other target: these bytes.
  std::vector<uint8_t> payload;
  uint8_t payload_format = 8;
  xcb_atom_t payload_type = XCB_ATOM_NONE;  // NONE = answer with the requested target's atom
  bool incr = false;                        // send the payload with the INCR protocol
  size_t incr_chunk = 64;
  uint32_t incr_hint = 0;                   // size announced in the INCR property
  bool grow = false;                        // each later request gets a longer payload
};

class Peer {
public:
  xcb_connection_t* c = nullptr;
  xcb_window_t win = 0;
  xcb_atom_t CLIPBOARD, TARGETS, ATOM, INCR, PNG, PROP;

  Peer() {
    ensure_x_server();
    c = xcb_connect(nullptr, nullptr);
    if (xcb_connection_has_error(c)) { fprintf(stderr, "x11_peer: no X connection\n"); abort(); }
    xcb_screen_t* s = xcb_setup_roots_iterator(xcb_get_setup(c)).data;
    win = xcb_generate_id(c);
    uint32_t mask = XCB_EVENT_MASK_PROPERTY_CHANGE;
    xcb_create_window(c, 0, win, s->root, 0, 0, 1, 1, 0, XCB_WINDOW_CLASS_INPUT_OUTPUT,
                      s->root_visual, XCB_CW_EVENT_MASK, &mask);
    CLIPBOARD = intern(c, "CLIPBOARD");
    TARGETS = intern(c, "TARGETS");
    ATOM = intern(c, "ATOM");
    INCR = intern(c, "INCR");
    PNG = intern(c, "image/png");
    PROP = intern(c, "CLIP_FUZZ_PEER");
    xcb_flush(c);
    // The event thread lives as long as the process (never joined).
    (new std::thread([this] { loop(); }))->detach();
  }

  // Largest property payload one ChangeProperty request can carry.
  size_t max_property_bytes() {
    return (size_t)xcb_get_maximum_request_length(c) * 4 - 64;
  }

  // Install a new plan and (re)take CLIPBOARD ownership; returns once the server has processed it.
  void own(const Plan& p) {
    {
      std::lock_guard<std::mutex> g(mu_);
      plan_ = p;
      requests_ = 0;
      incr_req_ = 0;
    }
    xcb_set_selection_owner(c, win, CLIPBOARD, XCB_CURRENT_TIME);
    free(xcb_get_selection_owner_reply(c, xcb_get_selection_owner(c, CLIPBOARD), nullptr));
  }

  // Act as a requestor: ask the CLIPBOARD owner (clip) for `target`, wait for its SelectionNotify
  // and return the property contents. clip always answers a SelectionRequest with a
  // SelectionNotify (handle_selection_request_event), so this does not need a timeout.
  bool request(xcb_atom_t target, std::vector<uint8_t>& out, xcb_atom_t* type = nullptr) {
    xcb_delete_property(c, win, PROP);
    xcb_convert_selection(c, win, CLIPBOARD, target, PROP, XCB_CURRENT_TIME);
    xcb_flush(c);
    xcb_selection_notify_event_t ev;
    {
      std::unique_lock<std::mutex> g(mu_);
      cv_.wait(g, [this] { return !notifies_.empty(); });
      ev = notifies_.front();
      notifies_.pop_front();
    }
    out.clear();
    if (ev.property == XCB_ATOM_NONE) return false;
    xcb_get_property_reply_t* r = xcb_get_property_reply(
      c, xcb_get_property(c, 1, win, ev.property, XCB_GET_PROPERTY_TYPE_ANY, 0, 0x1fffffff),
      nullptr);
    if (!r) return false;
    const uint8_t* v = (const uint8_t*)xcb_get_property_value(r);
    out.assign(v, v + xcb_get_property_value_length(r));  // length in bytes
    if (type) *type = r->type;
    free(r);
    return true;
  }

private:
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<xcb_selection_notify_event_t> notifies_;
  Plan plan_;
  unsigned requests_ = 0;
  // INCR transfer in progress
  xcb_window_t incr_req_ = 0;
  xcb_atom_t incr_prop_ = 0, incr_type_ = 0;
  std::vector<uint8_t> incr_data_;
  size_t incr_off_ = 0;

  static uint32_t units(size_t bytes, uint8_t format) { return bytes / (format / 8); }

  void loop() {
    while (xcb_generic_event_t* e = xcb_wait_for_event(c)) {
      int t = e->response_type & ~0x80;
      if (t == XCB_SELECTION_REQUEST) {
        on_request((xcb_selection_request_event_t*)e);
      } else if (t == XCB_SELECTION_NOTIFY) {
        std::lock_guard<std::mutex> g(mu_);
        notifies_.push_back(*(xcb_selection_notify_event_t*)e);
        cv_.notify_all();
      } else if (t == XCB_PROPERTY_NOTIFY) {
        on_property((xcb_property_notify_event_t*)e);
      }
      free(e);
    }
  }

  void on_request(xcb_selection_request_event_t* r) {
    std::lock_guard<std::mutex> g(mu_);
    xcb_selection_notify_event_t ev = {};
    ev.response_type = XCB_SELECTION_NOTIFY;
    ev.time = r->time;
    ev.requestor = r->requestor;
    ev.selection = r->selection;
    ev.target = r->target;
    ev.property = r->property;
    if (r->target == TARGETS) {
      const Plan& p = plan_;
      xcb_change_property(c, XCB_PROP_MODE_REPLACE, r->requestor, r->property, ATOM,
                          p.targets_format, units(p.targets.size(), p.targets_format),
                          p.targets.data());
    } else {
      std::vector<uint8_t> data = plan_.payload;
      if (plan_.grow)
        data.insert(data.end(), requests_, (uint8_t)'A');
      ++requests_;
      xcb_atom_t type = plan_.payload_type ? plan_.payload_type : r->target;
      if (plan_.incr && !data.empty()) {
        uint32_t hint = plan_.incr_hint;
        xcb_change_property(c, XCB_PROP_MODE_REPLACE, r->requestor, r->property, INCR, 32, 1,
                            &hint);
        uint32_t mask = XCB_EVENT_MASK_PROPERTY_CHANGE;
        xcb_change_window_attributes(c, r->requestor, XCB_CW_EVENT_MASK, &mask);
        incr_req_ = r->requestor;
        incr_prop_ = r->property;
        incr_type_ = type;
        incr_data_ = std::move(data);
        incr_off_ = 0;
      } else {
        uint8_t f = plan_.payload_format;
        xcb_change_property(c, XCB_PROP_MODE_REPLACE, r->requestor, r->property, type, f,
                            units(data.size(), f), data.data());
      }
    }
    xcb_send_event(c, 0, r->requestor, 0, (const char*)&ev);
    xcb_flush(c);
  }

  // INCR: the requestor deletes the property to ask for the next chunk; a zero-length chunk ends
  // the transfer.
  void on_property(xcb_property_notify_event_t* p) {
    std::lock_guard<std::mutex> g(mu_);
    if (!incr_req_ || p->window != incr_req_ || p->atom != incr_prop_ ||
        p->state != XCB_PROPERTY_DELETE)
      return;
    size_t n = std::min(plan_.incr_chunk, incr_data_.size() - incr_off_);
    xcb_change_property(c, XCB_PROP_MODE_REPLACE, incr_req_, incr_prop_, incr_type_, 8, n,
                        incr_data_.data() + incr_off_);
    incr_off_ += n;
    if (n == 0) incr_req_ = 0;  // transfer finished
    xcb_flush(c);
  }
};

}  // namespace peer
