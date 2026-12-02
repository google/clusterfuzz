# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License. You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
FROM gcr.io/clusterfuzz-images/base:ubuntu-24-04

# Pinning the latest datastore emulator version that works with Java 17, as
# google-cloud-cli-datastore-emulator >= 592.0.0 requires Java 25.
# TOOD(ochang):Also need libnss3 libfreetype6 libfontconfig1 libgconf-2-4 xvfb for chrome-driver.
RUN apt-get update &&     apt-get install -y         gettext-base         git         golang-go         google-cloud-cli-app-engine-go         google-cloud-cli-app-engine-python         google-cloud-cli-app-engine-python-extras         google-cloud-cli-datastore-emulator=591.0.0-0         google-cloud-cli-gke-gcloud-auth-plugin         google-cloud-cli-pubsub-emulator         kubectl         liblzma-dev         openjdk-21-jdk

# Install Bazel as per https://docs.bazel.build/versions/master/install-ubuntu.html#using-bazel-custom-apt-repository.
RUN echo "deb [arch=amd64] http://storage.googleapis.com/bazel-apt stable jdk1.8" | tee /etc/apt/sources.list.d/bazel.list &&     curl https://storage.googleapis.com/www.bazel.build/bazel-release.pub.gpg | apt-key add - &&     apt-get update &&     apt-get install -y bazel

# The base image doesn't ship npm, so take the one bundled with the same Node
# release for bower and polymer-bundler.
RUN curl -sSL https://nodejs.org/dist/v22.23.4/node-v22.23.4-linux-x64.tar.xz | \
    tar -xJ --strip-components=1 -C /usr/local/node \
        node-v22.23.4-linux-x64/lib/node_modules/npm \
        node-v22.23.4-linux-x64/bin/npm \
        node-v22.23.4-linux-x64/bin/npx && \
    npm install -g bower polymer-bundler && \
    rm -rf /root/.npm

# Install latest Chrome stable, needed for chromedriver testing.
RUN curl -s https://dl-ssl.google.com/linux/linux_signing_key.pub | apt-key add - &&     echo "deb [arch=amd64] http://dl.google.com/linux/chrome/deb/ stable main" >> /etc/apt/sources.list.d/google.list &&     apt-get update && apt-get install -y google-chrome-stable

# Install terraform.
RUN wget https://releases.hashicorp.com/terraform/1.5.6/terraform_1.5.6_linux_amd64.zip &&     echo "3de5135eecbdb882c7c941920846cc63b0685209f9f8532c6fc1460d9c58e347  terraform_1.5.6_linux_amd64.zip" | sha256sum --check --status &&     unzip terraform_1.5.6_linux_amd64.zip -d /usr/local/bin &&     rm terraform_1.5.6_linux_amd64.zip

# Container Builder mount.
VOLUME /workspace
WORKDIR /workspace

ENV BOT_TMPDIR /tmp
ENV ROOT_DIR /workspace
ENV PYTHONPATH $ROOT_DIR/src

ENV TEST_BOT_ENVIRONMENT 1
ENV PYTHONDONTWRITEBYTECODE 1

COPY setup deploy /usr/local/bin/
RUN chmod a+rx /usr/local/bin/*

# The ClusterFuzz checkout is typically mounted in with a different owner UID.
RUN git config --global --add safe.directory /workspace