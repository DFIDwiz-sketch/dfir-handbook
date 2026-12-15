// Collapsible chapters in the left navigation.
// Each section listed below is shown as a single line; clicking its title
// opens (or closes) the list of pages under it. The section's own index page
// stays reachable as the first "Overview" entry inside the submenu.
// To make another section collapsible, add its path (relative to the site root) here.
var DFIR_COLLAPSIBLE_SECTIONS = [
  'redteam/post-exploitation',
  'training/artex',
  'training/ai-accelerated-soc',
  'training/blue-team-essentials',
  'training/oscp',
  'training/network-forensics',
  'training/pcap-ir-labs'
];

function dfirSectionFor(pathname) {
  for (var i = 0; i < DFIR_COLLAPSIBLE_SECTIONS.length; i++) {
    var p = DFIR_COLLAPSIBLE_SECTIONS[i];
    var re = new RegExp('/' + p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '/$');
    if (re.test(pathname)) return p;
  }
  return null;
}

function dfirPrepareCollapsibleNav() {
  var links = document.querySelectorAll('.md-nav--primary a.md-nav__link[href]:not([data-dfir-overview])');
  Array.prototype.forEach.call(links, function (link) {
    var url;
    try { url = new URL(link.href, location.href); } catch (e) { return; }
    var section = dfirSectionFor(url.pathname);
    if (!section) return;

    var item = link.closest('li.md-nav__item--nested');
    if (!item || item.dataset.dfirCollapsibleReady) return;
    var toggle = item.querySelector(':scope > input.md-nav__toggle');
    var panel = item.querySelector(':scope > nav.md-nav');
    var list = panel && panel.querySelector(':scope > ul.md-nav__list');
    if (!toggle || !panel || !list) return;
    if (panel.contains(link)) return; // only the section's own title link
    item.dataset.dfirCollapsibleReady = 'true';
    item.classList.remove('md-nav__item--section');

    var overviewItem = document.createElement('li');
    overviewItem.className = 'md-nav__item';
    var overviewLink = document.createElement('a');
    overviewLink.href = link.href;
    overviewLink.className = 'md-nav__link';
    overviewLink.dataset.dfirOverview = 'true';
    overviewLink.textContent = document.documentElement.lang === 'ko' ? '개요' : 'Overview';
    if (location.pathname === url.pathname) {
      overviewLink.classList.add('md-nav__link--active');
      overviewLink.setAttribute('aria-current', 'page');
    }
    overviewItem.appendChild(overviewLink);
    list.insertBefore(overviewItem, list.firstChild);

    var button = document.createElement('button');
    button.type = 'button';
    button.className = link.className.replace('md-nav__link--active', '') + ' dfir-nav-toggle';
    // Main Training chapters keep the bold look of a section title.
    if (section.indexOf('training/') === 0) button.className += ' dfir-nav-toggle--bold';
    while (link.firstChild) button.appendChild(link.firstChild);
    panel.id = toggle.id + '_panel';
    button.setAttribute('aria-controls', panel.id);
    link.replaceWith(button);

    // Always open while you are reading a page inside the section; elsewhere,
    // remember what you chose for this browser tab.
    var key = 'dfir-nav-expanded:' + section;
    var inside = location.pathname.indexOf(url.pathname) === 0;
    var stored = null;
    try { stored = sessionStorage.getItem(key); } catch (e) {}
    toggle.checked = inside || stored === 'true';

    function syncExpansion(fromUser) {
      var state = toggle.checked ? 'true' : 'false';
      button.setAttribute('aria-expanded', state);
      panel.setAttribute('aria-expanded', state);
      item.classList.toggle('dfir-nav-open', toggle.checked);
      if (fromUser) {
        try {
          sessionStorage.setItem(key, toggle.checked ? 'true' : 'false');
        } catch (e) {}
      }
    }
    button.addEventListener('click', function () {
      toggle.checked = !toggle.checked;
      toggle.dispatchEvent(new Event('change', { bubbles: true }));
      syncExpansion(true);
    });
    syncExpansion(false);
  });
}

if (window.document$) {
  document$.subscribe(dfirPrepareCollapsibleNav);
} else if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', dfirPrepareCollapsibleNav);
} else {
  dfirPrepareCollapsibleNav();
}
