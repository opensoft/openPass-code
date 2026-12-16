// Keep the one-use code out of referrers and browser history. Only a verified
// app holding the original verifier can redeem it. Never offer a custom scheme.
const code = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
if (location.pathname === "/auth/android/finish" && /^[A-Za-z0-9_-]{43}$/.test(code)) {
  const link = document.getElementById("return");
  link.href = "/auth/android/return#" + code;
  link.hidden = false;
  setTimeout(() => { link.removeAttribute("href"); link.hidden = true; }, 60_000);
}
