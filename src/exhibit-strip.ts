/**
 * The exhibit strip at the top of the page is a jump menu: one in-page link per exhibit, the Challenge last.
 * This marks the link of the exhibit being read with aria-current="true", which underlines it: the exhibit whose
 * top most recently passed a line just under the sticky top bar, where a strip link lands it (scroll-margin-top in
 * style.css). Below the end of the Challenge panel (Further reading and after) no link is current.
 */
export function mountExhibitStrip(root: ParentNode = document): void {
  const links = Array.from(root.querySelectorAll<HTMLAnchorElement>('.exhibit-strip a.exhibit-strip-item[href^="#"]'));
  if (links.length === 0) return;

  let frame = 0;
  const update = (): void => {
    frame = 0;
    const bar = document.querySelector('.cl-topbar');
    const line = (bar ? bar.getBoundingClientRect().bottom : 0) + 32;
    // Exhibits that sit side by side in the grid share a top. Of those, the one the visitor jumped to (the URL hash)
    // wins, otherwise the first in page order.
    let current: HTMLAnchorElement | null = null;
    let currentTop = -Infinity;
    for (const link of links) {
      const target = document.getElementById(decodeURIComponent(link.hash.slice(1)));
      if (!target) continue;
      const top = target.getBoundingClientRect().top;
      if (top > line) continue;
      if (current === null || top > currentTop + 1 || link.hash === location.hash) {
        current = link;
        currentTop = top;
      }
    }
    const last = links[links.length - 1];
    const lastTarget = last ? document.getElementById(decodeURIComponent(last.hash.slice(1))) : null;
    if (current === last && lastTarget && lastTarget.getBoundingClientRect().bottom < line) current = null;
    for (const link of links) {
      if (link === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
  };

  window.addEventListener('scroll', () => {
    if (!frame) frame = requestAnimationFrame(update);
  }, { passive: true });
  window.addEventListener('resize', update);
  window.addEventListener('hashchange', update);
  update();
}
