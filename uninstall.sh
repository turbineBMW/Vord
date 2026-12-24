#!/usr/bin/env sh
# Remove what install.sh put in place (same PREFIX). The account and its
# encrypted vault cache stay in ~/.local/share/vord; log out in Vord first to
# remove them, or delete that directory.
set -eu
PREFIX="${PREFIX:-$HOME/.local}"
APP_ID=io.github.turbinebmw.Vord
rm -f "$PREFIX/bin/vord" \
  "$PREFIX/share/applications/$APP_ID.desktop" \
  "${XDG_CONFIG_HOME:-$HOME/.config}/autostart/$APP_ID.desktop" \
  "$PREFIX/share/icons/hicolor/scalable/apps/$APP_ID.svg" \
  "$PREFIX/share/icons/hicolor/symbolic/apps/$APP_ID-symbolic.svg"
rm -rf "$PREFIX/share/vord-browser"
for browser in chromium google-chrome google-chrome-beta google-chrome-unstable \
  BraveSoftware/Brave-Browser microsoft-edge vivaldi; do
  rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/$browser/NativeMessagingHosts/io.github.turbinebmw.vord.json"
done
for size in 16 24 32 48 64 128 256 512; do
  rm -f "$PREFIX/share/icons/hicolor/${size}x${size}/apps/$APP_ID.png"
done
gtk-update-icon-cache -q -t -f "$PREFIX/share/icons/hicolor" 2>/dev/null || true
update-desktop-database -q "$PREFIX/share/applications" 2>/dev/null || true
echo "Removed Vord from $PREFIX (settings stay in ~/.config/vord, the account in ~/.local/share/vord)."
