# Comprobador: ¿se movieron TODAS las partículas?
import runpy, numpy as np, sys
g = runpy.run_path(sys.argv[1] if len(sys.argv)>1 else "gravedad_rota.py")
quietas = int(np.sum(np.all(g["final"] == g["inicio"], axis=1)))
if quietas: print(f"❌ {quietas} de {g['N']} partículas no se movieron"); sys.exit(1)
print(f"✅ las {g['N']} partículas se movieron")
