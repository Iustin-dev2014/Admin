# syntax=docker/dockerfile:1.7
FROM python:3.12-slim-bookworm
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_CACHE_DIR=/root/.cache/pip OMP_NUM_THREADS=3 OPENBLAS_NUM_THREADS=3 MKL_NUM_THREADS=3 NUMEXPR_NUM_THREADS=3 NUMEXPR_MAX_THREADS=3 VECLIB_MAXIMUM_THREADS=3 BLIS_NUM_THREADS=3 OMP_DYNAMIC=TRUE MALLOC_ARENA_MAX=2 container=oci
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked --mount=type=cache,target=/var/lib/apt/lists,sharing=locked apt-get update && apt-get install -y --no-install-recommends bash ca-certificates curl git build-essential gcc g++ cmake libopenblas-dev pkg-config libffi-dev libssl-dev libgomp1 procps iproute2 tini 
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked --mount=type=cache,target=/var/lib/apt/lists,sharing=locked curl -fsSL https://deb.nodesource.com/setup_20.x | bash - && apt-get install -y --no-install-recommends nodejs
RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked python -m pip install setuptools wheel jupyterlab==4.7.0 jupyter-builder==1.4.0 jupyterhub==5.3.0 ipykernel==6.30.1 notebook==7.7.0 numpy threadpoolctl pandas scipy matplotlib scikit-learn requests httpx beautifulsoup4 pillow sympy polars pyarrow 'imageio>=2.34' 'imageio-ffmpeg>=0.5'
# CPU-only PyTorch ships oneDNN kernels; AMX/AVX-512 BF16 is dispatched only
# when the selected runner actually exposes those instructions.
RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked python -m pip install --retries 5 --timeout 60 torch --index-url https://download.pytorch.org/whl/cpu && python -c 'import torch; assert torch.backends.mkldnn.is_available()'
# Keep the immutable NEXORA spawn image fast. The MTX 3060 native engine
# is compiled on its selected runner by umn-vgpu-prepare-models and stored in
# the persistent, SHA-256-verified /opt/umn-vgpu/models/engine cache. This
# allows AVX-512/VNNI dispatch for that runner without cross-host binaries.
COPY vgpu-driver /opt/umn-vgpu-driver
LABEL umn.vgpu.native-engine="runner-cache-sha256-verified"
COPY python-sdk /opt/umn-nexora-python-sdk
COPY vgpu-command /usr/local/bin/vgpu
RUN install -m 0755 /opt/umn-vgpu-driver/prepare-vgpu-generative-models.sh /usr/local/bin/umn-vgpu-prepare-models && test -s /opt/umn-vgpu-driver/vgpu_driver/backend.py && python -m pip install --no-cache-dir --no-deps /opt/umn-nexora-python-sdk && nexora --help >/dev/null && python -c 'import importlib.util; assert importlib.util.find_spec("vgpu_driver") is None, "VGPU driver must not be installed in CPU images"'
COPY root-control/package.json /opt/umn-nexora-root-control/package.json
COPY root-control/.yarnrc.yml /opt/umn-nexora-root-control/.yarnrc.yml
RUN --mount=type=cache,target=/root/.cache/yarn,sharing=locked cd /opt/umn-nexora-root-control && jlpm install
COPY root-control/src/index.js /opt/umn-nexora-root-control/src/index.js
RUN cd /opt/umn-nexora-root-control && jupyter-builder build . && \
    mkdir -p /usr/local/share/jupyter/labextensions/@umn/nexora-root-control && \
    cp -a /opt/umn-nexora-root-control/labextension/. /usr/local/share/jupyter/labextensions/@umn/nexora-root-control/ && \
    find /usr/local/share/jupyter/labextensions/@umn/nexora-root-control -type d -exec chmod 0755 {} + && \
    find /usr/local/share/jupyter/labextensions/@umn/nexora-root-control -type f -exec chmod 0644 {} + && \
    chmod 0755 /usr/local/share/jupyter/labextensions /usr/local/share/jupyter/labextensions/@umn && \
    test -r /usr/local/share/jupyter/labextensions/@umn/nexora-root-control/package.json && \
    jupyter labextension list
COPY root-control/nexora-entrypoint /usr/local/bin/nexora-entrypoint
COPY root-control/nexora-poweroff /usr/local/sbin/umn-nexora-poweroff
RUN chmod 0755 /usr/local/bin/nexora-entrypoint /usr/local/bin/vgpu /usr/local/bin/umn-vgpu-prepare-models /usr/local/sbin/umn-nexora-poweroff && ln -sf /usr/local/sbin/umn-nexora-poweroff /usr/local/sbin/poweroff && ln -sf /usr/local/sbin/umn-nexora-poweroff /usr/local/sbin/shutdown && ln -sf /usr/local/sbin/umn-nexora-poweroff /usr/local/sbin/halt && groupadd --gid 1000 nexora && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/nexora --shell /bin/bash nexora && mkdir -p /workspace /tmp/nexora/runtime /tmp/nexora/data /tmp/nexora/config && chmod 0700 /tmp/nexora/runtime && chown -R 1000:1000 /workspace /home/nexora /tmp/nexora
ENV UMN_VGPU_PROFILE=ai UMN_VGPU_THREADS=auto UMN_VGPU_MODELS_DIR=/opt/umn-vgpu/models HOME=/home/nexora XDG_RUNTIME_DIR=/tmp/nexora/runtime JUPYTER_RUNTIME_DIR=/tmp/nexora/runtime JUPYTER_DATA_DIR=/tmp/nexora/data JUPYTER_CONFIG_DIR=/tmp/nexora/config
USER 1000:1000
WORKDIR /workspace
EXPOSE 8888
ENTRYPOINT ["/usr/local/bin/nexora-entrypoint"]
CMD ["jupyterhub-singleuser","--ip=0.0.0.0","--port=8888","--ServerApp.allow_remote_access=True","--ServerApp.root_dir=/workspace"]
