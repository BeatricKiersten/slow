# >>> sc-1forcr-auto-menu-login >>>
if [[ $- == *i* ]] && [[ "${EUID:-$(id -u)}" -eq 0 ]] && [[ -t 0 && -t 1 ]]; then
  if [[ -n "${SSH_CONNECTION:-}" ]] && [[ -z "${SSH_ORIGINAL_COMMAND:-}" ]] && [[ -z "${SC_MENU_AUTO_STARTED:-}" ]]; then
    if [[ -x /usr/local/sbin/menu ]]; then
      export SC_MENU_AUTO_STARTED=1
      /usr/local/sbin/menu || true
    fi
  fi
fi
# <<< sc-1forcr-auto-menu-login <<<
