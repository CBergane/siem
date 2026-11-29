/* Native dialog supplies modal focus containment and an inert background. */
(() => {
    'use strict';
    const trigger = document.getElementById('mobile-nav-toggle');
    const drawer = document.getElementById('mobile-navigation');
    const closeButton = document.getElementById('mobile-nav-close');
    if (!trigger || !drawer || !closeButton) return;
    const desktop = window.matchMedia('(min-width: 1280px)');
    const properties = ['overflow', 'position', 'top', 'width'];
    let saved = null;
    trigger.hidden = desktop.matches;

    function close() {
        if (drawer.open) drawer.close();
        restore();
    }

    function restore() {
        if (!saved || drawer.open) return;
        properties.forEach((property, index) => { document.body.style[property] = saved.styles[index]; });
        window.scrollTo(...saved.scroll);
        saved = null;
        trigger.setAttribute('aria-expanded', 'false');
        const target = desktop.matches ? document.querySelector('#desktop-navigation a') : trigger;
        target?.focus({ preventScroll: true });
    }

    trigger.addEventListener('click', () => {
        if (desktop.matches || drawer.open) return;
        const scroll = [window.scrollX, window.scrollY];
        const styles = properties.map(property => document.body.style[property]);
        drawer.showModal();
        saved = { scroll, styles };
        Object.assign(document.body.style, { overflow: 'hidden', position: 'fixed', top: `-${scroll[1]}px`, width: '100%' });
        trigger.setAttribute('aria-expanded', 'true');
        closeButton.focus({ preventScroll: true });
    });
    closeButton.addEventListener('click', close);
    drawer.addEventListener('cancel', event => { event.preventDefault(); close(); });
    drawer.addEventListener('close', restore);
    drawer.addEventListener('click', event => {
        if (event.target.closest('a[href]')) { close(); return; }
        if (event.target !== drawer) return;
        const box = drawer.getBoundingClientRect();
        if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) close();
    });
    drawer.addEventListener('submit', close);
    desktop.addEventListener('change', () => {
        trigger.hidden = desktop.matches;
        if (desktop.matches) close();
    });
})();
