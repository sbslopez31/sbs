# SBS

App personal de finanzas. Página estática sin librerías externas; se instala desde el navegador y funciona sin internet.

- Este repositorio contiene solo el código. **Nunca subas copias de seguridad ni cifras reales.**
- Los datos se cifran en el dispositivo con AES-256-GCM. De la contraseña salen (PBKDF2, 600.000 vueltas, y HKDF) dos llaves: una cifra y otra sirve para entrar a la cuenta. Ni la contraseña ni la llave de cifrado se envían.
- La cuenta y la copia cifrada para sincronizar viven en Firebase (Authentication y Firestore). Se conecta en `config.js`; con `null` la app es solo local.
- `firestore.rules` son las reglas que deben estar publicadas en Firebase. Después de crear la cuenta hay que cerrar el registro allá y poner `registro: false`.
- Las copias (`SBS-copia-*.json`) usan el mismo cifrado. Sin la contraseña no se pueden abrir.
- Al publicar cambios, sube `VERSION` en `sw.js` para que los dispositivos se actualicen.
