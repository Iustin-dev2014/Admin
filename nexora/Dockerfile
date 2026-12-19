FROM python:3.12-slim-bookworm
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 OMP_NUM_THREADS=3 OPENBLAS_NUM_THREADS=3 MKL_NUM_THREADS=3 NUMEXPR_NUM_THREADS=3 NUMEXPR_MAX_THREADS=3 VECLIB_MAXIMUM_THREADS=3 BLIS_NUM_THREADS=3 OMP_DYNAMIC=TRUE MALLOC_ARENA_MAX=2 container=oci
RUN apt-get update && apt-get install -y --no-install-recommends bash ca-certificates curl git build-essential gcc g++ gfortran libopenblas-dev libffi-dev libssl-dev libgomp1 procps iproute2 tini systemd systemd-sysv dbus && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - && apt-get install -y --no-install-recommends nodejs && rm -rf /var/lib/apt/lists/*
RUN python -m pip install --no-cache-dir jupyterlab==4.7.0 jupyter-builder==1.4.0 jupyterhub==5.3.0 ipykernel==6.30.1 notebook==7.7.0 numpy pandas scipy matplotlib scikit-learn requests httpx beautifulsoup4 pillow sympy polars pyarrow
COPY root-control/package.json /opt/umn-nexora-root-control/package.json
COPY root-control/.yarnrc.yml /opt/umn-nexora-root-control/.yarnrc.yml
COPY root-control/src/index.js /opt/umn-nexora-root-control/src/index.js
RUN cd /opt/umn-nexora-root-control && jlpm install && jupyter-builder build . && \
    mkdir -p /usr/local/share/jupyter/labextensions/@umn/nexora-root-control && \
    cp -a /opt/umn-nexora-root-control/labextension/. /usr/local/share/jupyter/labextensions/@umn/nexora-root-control/ && \
    jupyter labextension list
RUN groupadd --gid 1000 nexora && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/nexora --shell /bin/bash nexora && mkdir -p /workspace /tmp/nexora /run/lock && chown -R 1000:1000 /workspace /home/nexora /tmp/nexora
COPY root-control/nexora-entrypoint /usr/local/bin/nexora-entrypoint
COPY root-control/nexora-singleuser /usr/local/bin/nexora-singleuser
COPY root-control/nexora-checkpoint-before-poweroff /usr/local/bin/nexora-checkpoint-before-poweroff
COPY root-control/nexora-singleuser.service /etc/systemd/system/nexora-singleuser.service
RUN chmod 0755 /usr/local/bin/nexora-entrypoint /usr/local/bin/nexora-singleuser /usr/local/bin/nexora-checkpoint-before-poweroff && mkdir -p /etc/systemd/system/multi-user.target.wants /etc/systemd/system/default.target.wants && ln -sf /etc/systemd/system/nexora-singleuser.service /etc/systemd/system/multi-user.target.wants/nexora-singleuser.service && ln -sf /etc/systemd/system/nexora-singleuser.service /etc/systemd/system/default.target.wants/nexora-singleuser.service
ENV HOME=/home/nexora JUPYTER_RUNTIME_DIR=/tmp/nexora/runtime JUPYTER_DATA_DIR=/tmp/nexora/data JUPYTER_CONFIG_DIR=/tmp/nexora/config
USER 1000:1000
WORKDIR /workspace
EXPOSE 8888
ENTRYPOINT ["/usr/local/bin/nexora-entrypoint"]
CMD ["/sbin/init"]
