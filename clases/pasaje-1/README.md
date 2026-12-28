---
title: "Un pasaje a la vez · Pasaje 1"
subtitle: "Diplomado en Transformación Digital · IA a Mano ✍️ · 15 minutos"
lang: es
---

**Meta:** corregir `"30"` a `30` en una copia del manifiesto y comprobar que ahora pasa la prueba.
**Al terminar, cada alumno tiene:** una copia propia, una prueba que pasa y algo que puede enseñar.

## 0–3 min · Observar
El docente muestra el `root.json` del paquete `pasaje-1.æ` y corre el validador:

```
python osw_pkg.py inspect pasaje-1.æ
→ valid: false
→ files[].bytes must be a non-negative integer
```

Pregunta al grupo: *¿qué ves distinto entre "30" y 30?* (texto vs. número). No dar la respuesta todavía.

## 3–10 min · Practicar (elige un camino)

| Camino | Qué hace el alumno |
|---|---|
| **En línea** | Duplica el Space del taller o hace fork de `LutheranInstitute/osw-package`, abre su copia de `root.json`, cambia `"bytes": "30"` por `"bytes": 30` y vuelve a correr la prueba. |
| **Local** | Descomprime `pasaje-1.æ` (es un ZIP), edita `root.json`, lo vuelve a comprimir con el mismo nombre y corre `python osw_pkg.py inspect pasaje-1.æ`. |
| **En papel** | Recibe el `root.json` impreso, encierra el error en un círculo, escribe la corrección y marca en la casilla qué dirá el validador: ☐ válido ☐ inválido. |

**Prueba:** `valid: true`. En papel, la prueba es leer la corrección en voz alta a un compañero y que coincida con la del docente.

## 10–15 min · Enseñar
En parejas, cada alumno explica en una frase *por qué* fallaba y *qué* cambió. El otro repite la explicación con sus palabras.

Cierre del docente: «Estructura, firma y aprobación humana son tres respuestas separadas. Pasar la prueba no da autoridad para publicar».

## Reglas del pasaje
- Una sola dificultad. Si aparece otro error, se anota para el próximo pasaje.
- Nadie necesita abrir una cuenta ni publicar para aprender.
- Se mide lo que el alumno puede hacer solo, no tokens ni commits.
- Descanso antes del siguiente pasaje.

## Para el docente
- Paquete: `pasaje-1.æ` (inválido a propósito). Validador: github.com/LutheranInstitute/osw-package · `osw_pkg.py`.
- Taller: commandprompt-ae-package.static.hf.space · Film de apoyo (60 s): *IA a Mano ✍️ · un pasaje a la vez*, en la sala æ://motion_pictures.

*Human://sourceware · æ:/// · Inteligencia compartida. Autoridad humana.*
