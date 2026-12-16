// Single ES-module entry point for templates/index.html.
//
// The order of these imports mirrors the order of the original inline
// <script> blocks so that DOMContentLoaded listeners are registered in the
// same relative order as before. Do not reorder without re-checking the page.
import './boot.js';
import './modals.js';              // shared dialog chrome: Escape, backdrop, close
import './ai-wizard.js';           // shared AI analysis wizard: what to analyse, then prompt
import './netdata-settings.js';    // Settings → Netdata (URL + write-only token)
import './groups.js';
import './app-core.js';           // imports ./suricata.js and ./sshkeys.js
import './toolbar.js';
import './monitoring-wizard.js';
import './wizard-fallback.js';
import './iframe-modals.js';     // docker + reports dialogs (iframes)
import './update-modal.js';      // update one container, in place
import './swarm-update.js';      // swarm: stack updates, versions to choose, milestones
import './swarm-containers.js';  // swarm: what this node is running - RAM, CPU, net
import './activity.js';       // what the app is doing right now (progress strip)
import './fleet-panel.js';        // homepage fleet column: live services + the update dialog
import './netdata-pane.js';       // homepage right column: per-node health + anomaly rate
import './shell.js';              // responsive shell: drawer, tab bar, view state
import './command-palette.js';    // ⌘K fast path over views/hosts/actions
import './overview.js';           // dashboard overview cards
import './compose-section.js';     // Settings → Docker: compose projects on non-swarm hosts
import './pwa.js';                // installable app: service worker + install button
