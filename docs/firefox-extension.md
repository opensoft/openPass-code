# Firefox extension development build

The Firefox toolbar extension works with the standalone vault at
`https://127.0.0.1:8443`. It uses a browser document identifier along with
the exact HTTPS origin when reviewing, saving, or filling a login. Use
desktop Firefox 153 or later for document identifier support.

## Install for local testing

1. Start the [standalone vault](standalone-vault.md#start-on-a-development-machine)
   at `https://127.0.0.1:8443` with an HTTPS certificate Firefox trusts.
2. From the code checkout, run `node scripts/build-firefox-extension.mjs dist/firefox`.
   The build writes its files into a new directory.
3. Open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on**,
   and select `dist/firefox/manifest.json`. Pin openPass from the Extensions menu
   if you want it on the toolbar. Firefox removes the temporary build at restart.

Sign in to the vault and unlock it. On the login page, open the toolbar popup
and enable **Save prompts**, then confirm Firefox's site access prompt. Review
and confirm saves or updates in the popup. Use **Choose a saved login** and
confirm the fill to populate a supported form. Turning off save prompts removes
openPass approval for that exact site.

This development package supports the login toolbar. The separate Chromium
form-tools handoff for checkout fields uses webpage-to-extension messaging.
Passkey storage belongs to openWallet.

[Firefox document identifier support](https://blog.mozilla.org/addons/2026/07/23/firefox-153-webextensions-api-updates/)
· [Webpage-to-extension messaging compatibility](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/manifest.json/externally_connectable)
