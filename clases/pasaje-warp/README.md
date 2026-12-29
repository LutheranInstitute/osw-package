# Pasaje Warp · 15 minutos

Dificultad real: el kernel corre, pero no sobre todas las partículas.

## 3 min · Observa
- Abre en Colab el cuaderno [01. Introduction to NVIDIA Warp](https://colab.research.google.com/github/NVIDIA/accelerated-computing-hub/blob/main/tutorials/warp/notebooks/01__intro_to_warp.ipynb) (gratis, sin GPU propia).
- Idea clave: `@wp.kernel` convierte una función de Python en código para CPU o GPU; `wp.tid()` es el número de cada hilo.

## 7 min · Practica
```
pip install warp-lang
python comprobar.py          # ❌ 9900 de 10000 partículas no se movieron
```
- Pista: ¿cuántos hilos lanza `wp.launch(..., dim=...)`?
- Arregla `gravedad_rota.py` y vuelve a correr `python comprobar.py` → ✅

## 5 min · Enseña
Explica en una frase: *dim dice cuántas veces corre el kernel; si es menor que tus datos, el resto se queda quieto.*

## Al terminar tienes
Tu copia arreglada, una prueba que pasa y algo que puedes enseñar.

---
Warp: Apache-2.0 © NVIDIA Corporation. Cuadernos: NVIDIA Accelerated Computing Hub. Materiales de esta clase: MIT · Instituto Luterano Latinoamericano.
