# Changelog

All notable changes to `xss-shield` will be documented in this file.

## v1.0.0 - 2026-02-07

### 🚀 Initial Release
- **Core Engine**: Zero-Dependency, custom Regex-based sanitization engine.
- **Protection Layers**: Warning-free input sanitization, output encoding, and pattern detection.
- **Policies**: Context-aware policies (`strict`, `moderate`, `relaxed`) with customization support.
- **Dashboard**: Real-time attack monitoring with charts and detailed logs.
- **CSP**: Automatic Content Security Policy management with nonce generation.
- **Laravel Integration**: Middleware, Blade Directives (`@xss`, `@xssHtml`), and Validation Rules.
- **Hardening**: Protection against obfuscated protocols (`java script:`), CSS injection, and SVG vectors.
- **Performance**: Lazy-loading architecture and caching for minimal overhead.
