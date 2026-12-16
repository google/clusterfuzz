# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License. You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
FROM gcr.io/clusterfuzz-images/base:ubuntu-24-04

ENV UPDATE_WEB_TESTS True

# Put in the build context by build.sh, so the request can be authenticated.
COPY install-build-deps.py /tmp/install-build-deps.py
# Note: snapcraft installation seems to always fail.
RUN ln -s /usr/local/bin/python3.11 /usr/local/bin/python3
RUN apt-get update && echo ttf-mscorefonts-installer msttcorefonts/accepted-mscorefonts-eula select true | debconf-set-selections &&     sed -i s/snapcraft/doesnotexist/ /tmp/install-build-deps.py &&     sed -i "s/if requires_pinned_linux_libc():/if False:/" /tmp/install-build-deps.py &&     chmod u+x /tmp/install-build-deps.py &&     /tmp/install-build-deps.py --backwards-compatible --no-prompt --no-chromeos-fonts --syms --lib32


# libcups2t64:i386 (Ubuntu 24.04 t64 name) is required by 32-bit Chrome builds
# (https://crbug.com/595696236). install-build-deps.py doesn't list 32-bit
# libcups and skips libgtk-3-0:i386 before applying t64 renames. Re-check on
# OS upgrades and drop once install-build-deps.py installs 32-bit libcups.
RUN dpkg --add-architecture i386 && \
    apt-get update && \
    apt-get install -y \
        autofs \
        dbus-x11 \
        blackbox \
        libcups2t64:i386 \
        libdconf1 \
        libdconf1:i386 \
        libgbm1:i386 \
        libgles2 \
        nfs-common \
        nodejs \
        pulseaudio \
        xdotool \
        xvfb

# Needed for older versions of Chrome.
RUN ln -s /usr/lib/x86_64-linux-gnu/libudev.so /usr/lib/x86_64-linux-gnu/libudev.so.0

# Get pre-built msan libraries (with and without origin tracking).
RUN mkdir /msan-chained-origins && \
    curl -o /msan-chained-origins/libs.zip https://clusterfuzz-chromium-msan-libs.storage.googleapis.com/16.04/chained-origins/latest-201906130139.zip && \
    unzip /msan-chained-origins/libs.zip -d /msan-chained-origins && \
    rm /msan-chained-origins/libs.zip && \
    mkdir /msan-no-origins && \
    curl -o /msan-no-origins/libs.zip https://clusterfuzz-chromium-msan-libs.storage.googleapis.com/16.04/no-origins/latest-201906130139.zip && \
    unzip /msan-no-origins/libs.zip -d /msan-no-origins && \
    rm /msan-no-origins/libs.zip

ENV INSTRUMENTED_LIBRARIES_PATHS_MSAN_CHAINED /msan-chained-origins/lib/x86_64-linux-gnu:/msan-chained-origins/usr/lib/x86_64-linux-gnu
ENV INSTRUMENTED_LIBRARIES_PATHS_MSAN_NO_ORIGINS /msan-no-origins/lib/x86_64-linux-gnu:/msan-no-origins/usr/lib/x86_64-linux-gnu
ENV BOT_CONFIG linux_docker

COPY setup.sh setup_x.sh start.sh /data/

CMD ["bash", "-ex", "/data/start.sh"]
