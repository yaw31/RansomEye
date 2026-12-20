"""On-demand portable Ollama launcher; never starts the detector or pulls models."""
import json
import os
from pathlib import Path
import subprocess
import threading
import time

import psutil

from .ollama import OllamaClient, ModelUnavailable, HOST, PORT

LOCK=threading.Lock()


def model_home():return Path(__file__).resolve().parents[3]/'models'


def environment(home):
    env=os.environ.copy()
    env.update(OLLAMA_HOST=f'{HOST}:{PORT}',OLLAMA_MODELS=str(home/'ollama-models'),
        OLLAMA_NO_CLOUD='1',OLLAMA_NUM_PARALLEL='1',OLLAMA_MAX_LOADED_MODELS='1',
        OLLAMA_MAX_QUEUE='2',OLLAMA_KEEP_ALIVE='60s')
    return env


def ensure_running(home=None):
    home=Path(home) if home else model_home()
    probe=OllamaClient(timeout=2,autostart=False)
    try:return probe.identity()
    except ModelUnavailable:pass
    with LOCK:
        try:return probe.identity()
        except ModelUnavailable:pass
        executable=home/'ollama-v0.34.3'/'ollama.exe'
        if not executable.is_file() or not (home/'qwen3-1.7b-lock.json').is_file():
            raise ModelUnavailable('Portable Ollama and Qwen3-1.7B need local provisioning')
        with (home/'ollama-runtime.log').open('ab') as log:
            child=psutil.Popen([str(executable),'serve'],cwd=str(home),env=environment(home),
                stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            if child.poll() is not None:break
            try:
                identity=probe.identity()
                (home/'ollama-process.json').write_text(json.dumps({'pid':child.pid,'created':child.create_time(),'exe':str(executable)}),encoding='utf-8')
                return identity
            except ModelUnavailable:time.sleep(.2)
        if child.poll() is None:
            child.terminate();child.wait(timeout=5)
        raise ModelUnavailable('Portable Ollama failed to start; monitoring is unaffected')
