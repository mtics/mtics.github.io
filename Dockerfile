FROM ruby:3.4.10-slim-bookworm@sha256:6760b6e46941fb77f8229f52d1745a629a20f148c8685226d76758fcb6e33766 AS bundle-builder

ARG BUNDLER_VERSION=2.6.9
ARG DEBIAN_SNAPSHOT=20261219T000000Z

ENV BUNDLE_DEPLOYMENT=true \
    BUNDLE_PATH=/usr/local/bundle \
    DEBIAN_FRONTEND=noninteractive

WORKDIR /srv/jekyll

COPY Gemfile Gemfile.lock ./
COPY gems/jekyll-3rd-party-libraries gems/jekyll-3rd-party-libraries

RUN mkdir -p /etc/apt/mirrors && \
    printf "https://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}\tpriority:1\nhttp://deb.debian.org/debian\tpriority:2\ttype:deb\n" \
        > /etc/apt/mirrors/debian.list && \
    printf "https://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}\tpriority:1\nhttp://deb.debian.org/debian-security\tpriority:2\ttype:deb\n" \
        > /etc/apt/mirrors/debian-security.list && \
    sed -i \
        -e "s|http://deb.debian.org/debian-security|mirror+file:/etc/apt/mirrors/debian-security.list|g" \
        -e "s|http://deb.debian.org/debian|mirror+file:/etc/apt/mirrors/debian.list|g" \
        /etc/apt/sources.list.d/debian.sources && \
    ! grep -q "deb.debian.org" /etc/apt/sources.list.d/debian.sources && \
    printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "8";\n' > /etc/apt/apt.conf.d/99snapshot && \
    apt-get update --error-on=any && \
    apt-get -y --no-install-recommends dist-upgrade && \
    apt-get install -y --no-install-recommends \
        build-essential \
        git \
        zlib1g-dev && \
    bundle _${BUNDLER_VERSION}_ --version && \
    bundle install --jobs 4 --retry 3 && \
    apt-get -s dist-upgrade > /tmp/apt-upgrade-plan && \
    ! grep -q '^Inst ' /tmp/apt-upgrade-plan && \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/*

ADD --checksum=sha256:626d044d975ab2daac759bf898416f1b51e2cb8dcd6727c2b5b5b28b97ead2e1 https://rubygems.org/downloads/resolv-0.7.2.gem /tmp/resolv-0.7.2.gem
RUN gem install --local --no-document --install-dir /usr/local/lib/ruby/gems/3.4.0 /tmp/resolv-0.7.2.gem && \
    rm /tmp/resolv-0.7.2.gem

FROM node:24.18.0-bookworm-slim@sha256:cb4e8f7c443347358b7875e717c29e27bf9befc8f5a26cf18af3c3dec80e58c5 AS node-runtime
FROM python:3.13.15-slim-bookworm@sha256:ed86c82274b3c69b52fb5820f358f0bd7df0b603332063cb5c6e32bd220c3e6e AS python-runtime
# Keep the original wheel and vendor inventory in both pip and ensurepip.
COPY requirements-build.txt /tmp/python-lock.txt
RUN set -eu; \
    seed=/usr/local/lib/python3.13/ensurepip; \
    sed -n '/^pip==/,/[^\\]$/p' /tmp/python-lock.txt > /tmp/seed.txt; \
    python3 -m pip download --no-cache-dir --only-binary=:all: --require-hashes --no-deps -r /tmp/seed.txt -d /tmp/wheels; \
    wheel=/tmp/wheels/pip-26.3-py3-none-any.whl; \
    python3 -m pip install --no-index --no-deps --force-reinstall "$wheel"; \
    python3 -c 'import zipfile, sys; files=zipfile.ZipFile(sys.argv[1]).namelist(); assert "pip/_vendor/pkg_resources/__init__.py" in files and not any("package_index.py" in f or "/setuptools/" in f for f in files)' "$wheel"; \
    rm -f "$seed"/_bundled/pip-*.whl; \
    cp "$wheel" "$seed/_bundled/"; \
    sed -i 's/^_PIP_VERSION = .*/_PIP_VERSION = "26.3"/' "$seed/__init__.py"; \
    python3 -m venv /tmp/check-venv; \
    /tmp/check-venv/bin/python -c 'import pip; assert pip.__version__ == "26.3"'; \
    rm -rf /tmp/check-venv /tmp/wheels /tmp/seed.txt /tmp/python-lock.txt
FROM ruby:3.4.10-slim-bookworm@sha256:6760b6e46941fb77f8229f52d1745a629a20f148c8685226d76758fcb6e33766

ARG BUNDLER_VERSION=2.6.9
ARG CHROMIUM_VERSION=156.0.8078.149-1~deb12u1
ARG DEBIAN_SNAPSHOT=20261219T000000Z
ARG NODE_VERSION=24.18.0
ARG NPM_VERSION=11.21.3
ARG PYTHON_VERSION=3.13.15
ARG APP_GID=1000
ARG APP_UID=1000
ARG APP_USER=jekyll

ENV BUNDLE_DEPLOYMENT=true \
    DEBIAN_FRONTEND=noninteractive \
    EXECJS_RUNTIME=Node \
    JEKYLL_ENV=production \
    LANG=en_US.UTF-8 \
    LANGUAGE=en_US:en \
    LC_ALL=en_US.UTF-8

LABEL authors="Amir Pourmand,George Araújo" \
      description="Docker image for al-folio academic template" \
      maintainer="Amir Pourmand"

# Node and Python are copied from exact runtime images; Python 3.13 is supported
# by the canonical RenderCV 2.8 validator and renderer.
COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=python-runtime /usr/local /usr/local

RUN mkdir -p /etc/apt/mirrors && \
    printf "https://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}\tpriority:1\nhttp://deb.debian.org/debian\tpriority:2\ttype:deb\n" \
        > /etc/apt/mirrors/debian.list && \
    printf "https://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}\tpriority:1\nhttp://deb.debian.org/debian-security\tpriority:2\ttype:deb\n" \
        > /etc/apt/mirrors/debian-security.list && \
    sed -i \
        -e "s|http://deb.debian.org/debian-security|mirror+file:/etc/apt/mirrors/debian-security.list|g" \
        -e "s|http://deb.debian.org/debian|mirror+file:/etc/apt/mirrors/debian.list|g" \
        /etc/apt/sources.list.d/debian.sources && \
    ! grep -q "deb.debian.org" /etc/apt/sources.list.d/debian.sources && \
    printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "8";\n' > /etc/apt/apt.conf.d/99snapshot && \
    apt-get update --error-on=any && \
    apt-get -y --no-install-recommends dist-upgrade && \
    apt-get install -y --no-install-recommends \
        chromium="${CHROMIUM_VERSION}" \
        git \
        imagemagick \
        locales \
        poppler-utils && \
    bundle _${BUNDLER_VERSION}_ --version && \
    sed -i '/en_US.UTF-8/s/^# //g' /etc/locale.gen && \
    locale-gen && \
    apt-get -s dist-upgrade > /tmp/apt-upgrade-plan && \
    ! grep -q '^Inst ' /tmp/apt-upgrade-plan && \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/*

COPY --from=bundle-builder /usr/local/lib/ruby/gems/3.4.0 /usr/local/lib/ruby/gems/3.4.0
RUN cp /usr/local/lib/ruby/gems/3.4.0/gems/resolv-0.7.2/lib/resolv.rb \
        /usr/local/lib/ruby/3.4.0/resolv.rb && \
    rm /usr/local/lib/ruby/gems/3.4.0/specifications/default/resolv-0.7.1.gemspec && \
    cmp /usr/local/lib/ruby/3.4.0/resolv.rb \
        /usr/local/lib/ruby/gems/3.4.0/gems/resolv-0.7.2/lib/resolv.rb && \
    ruby -rresolv -e 'abort unless Gem::Specification.find_by_name("resolv").version.to_s == "0.7.2"'

ADD --checksum=sha256:ee5fc68e724c4bdba38db9d96d9c661d4e736e4be7001ae44d2fbbaa52159514 https://registry.npmjs.org/npm/-/npm-11.21.3.tgz /tmp/npm.tgz
# npm 11 still calls the stream API removed by tar 8.
ADD --checksum=sha256:134ec412a04dfb0954f61f410dc4f740ed712d65715e87138de3c8c5b851e581 https://registry.npmjs.org/tar/-/tar-8.1.10.tgz /tmp/tar.tgz
COPY bin/npm-tar8.patch /tmp/npm-tar8.patch
RUN rm -rf /usr/local/lib/node_modules/npm && \
    mkdir -p /usr/local/lib/node_modules/npm && \
    tar -xzf /tmp/npm.tgz --strip-components=1 -C /usr/local/lib/node_modules/npm && \
    ln -sfn ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && \
    ln -sfn ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx && \
    test "$(node -p 'require("/usr/local/lib/node_modules/npm/node_modules/tar/package.json").version')" = "7.5.22" && \
    git -C /usr/local/lib/node_modules/npm apply /tmp/npm-tar8.patch && \
    rm -rf /usr/local/lib/node_modules/npm/node_modules/tar && \
    mkdir -p /usr/local/lib/node_modules/npm/node_modules/tar && \
    tar -xzf /tmp/tar.tgz --strip-components=1 -C /usr/local/lib/node_modules/npm/node_modules/tar && \
    test "$(node -p 'require("/usr/local/lib/node_modules/npm/node_modules/tar/package.json").version')" = "8.1.10" && \
    test "$(npm --version)" = "${NPM_VERSION}" && \
    test "$(node -p 'require("/usr/local/lib/node_modules/npm/node_modules/undici/package.json").version')" = "6.29.1" && \
    test "$(node -p 'require("/usr/local/lib/node_modules/npm/node_modules/brace-expansion/package.json").version')" = "5.0.12" && \
    rm /tmp/npm.tgz /tmp/tar.tgz /tmp/npm-tar8.patch

RUN groupadd --gid "${APP_GID}" "${APP_USER}" && \
    useradd --uid "${APP_UID}" --gid "${APP_GID}" --create-home --shell /bin/bash "${APP_USER}"

COPY requirements-build.txt /tmp/requirements-build.txt
RUN test "$(python3 --version)" = "Python ${PYTHON_VERSION}" && \
    test "$(node --version)" = "v${NODE_VERSION}" && \
    python3 -m pip install --no-cache-dir --break-system-packages --require-hashes -r /tmp/requirements-build.txt && \
    rm /tmp/requirements-build.txt

ENV HOME=/home/jekyll \
    BUNDLE_PATH=/usr/local/bundle

WORKDIR /srv/jekyll

# Keep dependency installation cacheable and fail if the manifest and lock drift.
COPY Gemfile Gemfile.lock ./
COPY gems/jekyll-3rd-party-libraries gems/jekyll-3rd-party-libraries
COPY --from=bundle-builder /usr/local/bundle /usr/local/bundle
RUN bundle _${BUNDLER_VERSION}_ check && \
    chown -R jekyll:jekyll /usr/local/bundle /home/jekyll /srv/jekyll

# MRI does not load the JRuby-only JARs bundled by these gems. Keep the final
# image Java-free so an unrelated Java artifact DB cannot block site releases.
RUN rm \
      /usr/local/bundle/ruby/3.4.0/gems/http_parser.rb-0.8.1/ext/ruby_http_parser/vendor/http-parser-java/ext/primitives.jar \
      /usr/local/bundle/ruby/3.4.0/gems/concurrent-ruby-1.3.8/lib/concurrent-ruby/concurrent/concurrent_ruby.jar && \
    test -z "$(find / -xdev -type f -name '*.jar' -print)"

COPY --chmod=0755 bin/entry_point.sh /usr/local/bin/entry_point.sh

EXPOSE 8080 35729

USER jekyll

CMD ["/usr/local/bin/entry_point.sh"]
