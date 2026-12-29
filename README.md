# SBS

App personal de finanzas. Página estática, sin servidor ni librerías externas; se instala desde el navegador y funciona sin internet.

- Este repositorio contiene solo el código. **Nunca subas copias de seguridad ni cifras reales.**
- Los datos se guardan en el navegador, cifrados con AES-256-GCM. La llave sale de la contraseña con PBKDF2 (SHA-256, 600.000 vueltas) y no se guarda en ninguna parte.
- Las copias (`SBS-copia-*.json`) usan el mismo cifrado. Sin la contraseña no se pueden abrir.
- Al publicar cambios, sube `VERSION` en `sw.js` para que los dispositivos se actualicen.
