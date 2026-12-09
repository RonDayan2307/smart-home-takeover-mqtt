// Device icons. The markup is built only from constants and booleans (never from broker data),
// so it is safe to assign with innerHTML.

const door = (open, locked) => `<svg class="ico" viewBox="0 0 100 84"><rect x="22" y="4" width="56" height="78" rx="2" fill="none" stroke="#8b9bab" stroke-width="3"/>
  ${
    open
      ? '<polygon points="26,8 26,80 52,74 52,14" fill="#58a6ff55" stroke="#58a6ff" stroke-width="2"/><circle cx="48" cy="44" r="2.5" fill="#58a6ff"/>'
      : '<rect x="26" y="8" width="48" height="72" fill="#2b3744" stroke="#8b9bab"/><circle cx="66" cy="46" r="3" fill="#e6edf3"/>'
  }
  <g transform="translate(78,6)"><rect x="-9" y="6" width="18" height="14" rx="2" fill="${locked ? '#f85149' : '#3fb950'}"/>
  <path d="M-5 6 V1 a5 5 0 0 1 10 0 V6" fill="none" stroke="${locked ? '#f85149' : '#3fb950'}" stroke-width="2.4" ${locked ? '' : 'transform="translate(5,-3) rotate(20)"'}/></g></svg>`;

const alarm = (armed, triggered) => `<svg class="ico" viewBox="0 0 100 84"><path d="M25 62 a25 25 0 0 1 50 0 z" fill="${triggered ? '#f85149' : armed ? '#d29922' : '#2b3744'}" stroke="#8b9bab" stroke-width="2.5"/>
  <rect x="18" y="62" width="64" height="8" rx="2" fill="#8b9bab"/><rect x="46" y="28" width="8" height="8" rx="1" fill="#0f1419" opacity=".5"/>
  ${triggered ? '<path d="M10 40 q-6 10 0 20 M90 40 q6 10 0 20 M4 34 q-10 16 0 32 M96 34 q10 16 0 32" stroke="#f85149" stroke-width="3" fill="none"/>' : ''}</svg>`;

const led = (on) => `<svg class="ico" viewBox="0 0 100 84"><circle cx="50" cy="34" r="${on ? 30 : 0}" fill="#d2992233"/><path d="M36 50 V30 a14 14 0 0 1 28 0 V50 z" fill="${on ? '#ffd866' : '#2b3744'}" stroke="#8b9bab" stroke-width="2.5"/>
  <rect x="32" y="50" width="36" height="5" fill="#8b9bab"/><line x1="42" y1="55" x2="42" y2="74" stroke="#8b9bab" stroke-width="3"/><line x1="58" y1="55" x2="58" y2="70" stroke="#8b9bab" stroke-width="3"/></svg>`;

const buzzer = (on) => `<svg class="ico" viewBox="0 0 100 84"><circle cx="50" cy="42" r="26" fill="${on ? '#d29922' : '#2b3744'}" stroke="#8b9bab" stroke-width="2.5"/><circle cx="50" cy="42" r="6" fill="#0f1419"/>
  ${on ? '<path d="M84 28 q8 14 0 28 M92 20 q14 22 0 44" stroke="#d29922" stroke-width="3" fill="none"/>' : ''}</svg>`;

/** SVG markup for a device, given the `flags` from summarize(). */
export function deviceIcon(deviceId, flags) {
  switch (deviceId) {
    case 'door':
      return door(flags.open, flags.locked);
    case 'alarm':
      return alarm(flags.armed, flags.triggered);
    case 'led':
      return led(flags.on);
    default:
      return buzzer(flags.on);
  }
}