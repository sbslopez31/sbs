'use strict';
/* Conexión con Firebase. Estos datos identifican el proyecto y no son secretos:
   lo que protege la información es la contraseña, el cifrado y firestore.rules.
   Con null, la app funciona solo en este dispositivo.
   Ejemplo: window.SBS_NUBE = { proyecto: 'sbs-xxxxx', llave: 'AIza...', registro: true };
   Después de crear la cuenta, cambia registro a false. */
window.SBS_NUBE = { proyecto: 'sbs-cuentas', llave: 'AIzaSyCIHAjqgTIKp2JSXXUnGGvwGiA3NNgpH2o', registro: false };
