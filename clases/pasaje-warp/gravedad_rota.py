# Pasaje Warp · artefacto ROTO a propósito. Encuentra el error.
import numpy as np, warp as wp
N=10_000; dt=0.01
@wp.kernel
def paso(pos: wp.array(dtype=wp.vec3), vel: wp.array(dtype=wp.vec3)):
    i = wp.tid()
    d2 = wp.length_sq(pos[i]) + 0.01
    acc = -1000.0 / d2 * wp.normalize(pos[i])
    vel[i] = vel[i] + acc * dt
    pos[i] = pos[i] + vel[i] * dt
rng = np.random.default_rng(42)
inicio = rng.normal(size=(N, 3)).astype(np.float32)
pos = wp.array(inicio, dtype=wp.vec3)
vel = wp.array(np.zeros((N, 3), np.float32), dtype=wp.vec3)
for _ in range(100):
    wp.launch(paso, dim=100, inputs=[pos, vel])
final = pos.numpy()
