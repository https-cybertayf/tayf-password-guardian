/* =========================================================
   TAYF PASSWORD GUARDIAN — SHARED SITE SCRIPT
   Used on static pages (Privacy, Terms, Security) for the
   navigation, theme toggle, and table-of-contents behavior.
   No password data is handled by this file.
   ========================================================= */
'use strict';

document.addEventListener('DOMContentLoaded', () => {

  /* ---- Theme toggle (kept in sync with the main app) ---- */
  const root = document.documentElement;
  const themeToggle = document.getElementById('themeToggle');
  function applyTheme(theme) {
    root.setAttribute('data-theme', theme);
    if (themeToggle) {
      themeToggle.setAttribute('aria-pressed', String(theme === 'light'));
      themeToggle.setAttribute('aria-label', theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
    }
    try { localStorage.setItem('tayf-theme', theme); } catch (e) { /* ignore */ }
  }
  let savedTheme = 'dark';
  try { savedTheme = localStorage.getItem('tayf-theme') || 'dark'; } catch (e) { /* ignore */ }
  applyTheme(savedTheme);
  if (themeToggle) {
    themeToggle.addEventListener('click', () => {
      applyTheme(root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
    });
  }

  /* ---- Mobile nav ---- */
  const burger = document.getElementById('navBurger');
  const navLinks = document.getElementById('navLinks');
  if (burger && navLinks) {
    burger.addEventListener('click', () => {
      const open = navLinks.classList.toggle('is-open');
      burger.setAttribute('aria-expanded', String(open));
      burger.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    });
    navLinks.querySelectorAll('a').forEach(link => {
      link.addEventListener('click', () => {
        navLinks.classList.remove('is-open');
        burger.setAttribute('aria-expanded', 'false');
      });
    });
  }

  /* ---- Table-of-contents scrollspy (legal pages only) ---- */
  const tocLinks = Array.from(document.querySelectorAll('.legal-toc a'));
  const legalSections = tocLinks
    .map(a => document.querySelector(a.getAttribute('href')))
    .filter(Boolean);
  if ('IntersectionObserver' in window && legalSections.length) {
    const observer = new IntersectionObserver((entries) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          const id = '#' + entry.target.id;
          tocLinks.forEach(a => a.classList.toggle('is-active', a.getAttribute('href') === id));
        }
      });
    }, { rootMargin: '-20% 0px -70% 0px', threshold: 0 });
    legalSections.forEach(s => observer.observe(s));
  }
});
