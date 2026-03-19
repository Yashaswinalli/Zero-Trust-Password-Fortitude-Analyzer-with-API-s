/* ============================================================
   Zero Trust Password Fortitude Analysis — Main JS
   Navbar, theme toggle, particles, hamburger menu
   ============================================================ */

document.addEventListener('DOMContentLoaded', () => {

    // ── Hamburger Menu ──────────────────────────────────
    const hamburger = document.getElementById('hamburger');
    const navLinks = document.getElementById('navLinks');
    if (hamburger && navLinks) {
        hamburger.addEventListener('click', () => {
            navLinks.classList.toggle('open');
        });
        document.addEventListener('click', e => {
            if (!hamburger.contains(e.target) && !navLinks.contains(e.target)) {
                navLinks.classList.remove('open');
            }
        });
    }

    // ── Navbar scroll effect ────────────────────────────
    const navbar = document.getElementById('navbar');
    if (navbar) {
        window.addEventListener('scroll', () => {
            if (window.scrollY > 20) {
                navbar.style.background = 'rgba(5, 8, 16, 0.97)';
                navbar.style.boxShadow = '0 4px 30px rgba(0,0,0,0.5)';
            } else {
                navbar.style.background = 'rgba(5, 8, 16, 0.85)';
                navbar.style.boxShadow = 'none';
            }
        });
    }

    // ── Theme Toggle ────────────────────────────────────
    const themeToggle = document.getElementById('themeToggle');
    const themeIcon = document.getElementById('themeIcon');
    const html = document.documentElement;

    const savedTheme = localStorage.getItem('ztpfa-theme') || 'dark';
    html.setAttribute('data-theme', savedTheme);
    updateThemeIcon(savedTheme);

    if (themeToggle) {
        themeToggle.addEventListener('click', () => {
            const current = html.getAttribute('data-theme');
            const next = current === 'dark' ? 'light' : 'dark';
            html.setAttribute('data-theme', next);
            localStorage.setItem('ztpfa-theme', next);
            updateThemeIcon(next);
        });
    }

    function updateThemeIcon(theme) {
        if (themeIcon) {
            themeIcon.className = theme === 'dark' ? 'fas fa-moon' : 'fas fa-sun';
        }
    }

    // ── Animated Background Particles ──────────────────
    const particlesContainer = document.getElementById('bgParticles');
    if (particlesContainer) {
        createParticles(particlesContainer, 20);
    }

    function createParticles(container, count) {
        for (let i = 0; i < count; i++) {
            const p = document.createElement('div');
            p.style.cssText = `
                position: absolute;
                width: ${Math.random() * 3 + 1}px;
                height: ${Math.random() * 3 + 1}px;
                background: rgba(0, 212, 255, ${Math.random() * 0.3 + 0.05});
                border-radius: 50%;
                left: ${Math.random() * 100}%;
                top: ${Math.random() * 100}%;
                animation: floatParticle ${Math.random() * 20 + 10}s ease-in-out infinite;
                animation-delay: ${Math.random() * 10}s;
                pointer-events: none;
            `;
            container.appendChild(p);
        }

        // Inject keyframes
        if (!document.getElementById('particle-kf')) {
            const style = document.createElement('style');
            style.id = 'particle-kf';
            style.textContent = `
                @keyframes floatParticle {
                    0%, 100% { transform: translate(0, 0) scale(1); opacity: 0.3; }
                    25% { transform: translate(${randPx()}, ${randPx()}) scale(1.2); opacity: 0.7; }
                    50% { transform: translate(${randPx()}, ${randPx()}) scale(0.8); opacity: 0.2; }
                    75% { transform: translate(${randPx()}, ${randPx()}) scale(1.1); opacity: 0.5; }
                }
            `;
            document.head.appendChild(style);
        }
    }

    function randPx() { return (Math.random() - 0.5) * 80 + 'px'; }

    // ── Scroll reveal animation ─────────────────────────
    const revealEls = document.querySelectorAll('.feature-card, .stat-card, .glass-card');
    if ('IntersectionObserver' in window) {
        const observer = new IntersectionObserver(entries => {
            entries.forEach(entry => {
                if (entry.isIntersecting) {
                    entry.target.style.opacity = '1';
                    entry.target.style.transform = 'translateY(0)';
                    observer.unobserve(entry.target);
                }
            });
        }, { threshold: 0.1 });

        revealEls.forEach(el => {
            el.style.opacity = '0';
            el.style.transform = 'translateY(24px)';
            el.style.transition = 'opacity 0.6s ease, transform 0.6s ease';
            observer.observe(el);
        });
    }
});
