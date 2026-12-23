# APT-Jev Harness runtime 1.0.0

This application image provides the APT-Jev endpoint log screening pipeline
and its inference environment. Use it with the matching APT-Jev Harness
release. Obtain model weights and the four JevHarness modules separately
under their respective terms as described in /opt/apt-jev/NOTICE.md.

Third-party components retain their own copyrights and license terms.
The model license does not cover this distribution. No extra restrictions
are imposed on the rights granted by the open source component licenses.

The NVIDIA runtime components are supplied solely for use by this
application on systems with NVIDIA GPUs, subject to their respective
licenses and restrictions. They are not offered as a standalone SDK.
See the component notices below and the CUDA license at
https://docs.nvidia.com/cuda/archive/13.0.2/eula/index.html
and the cuDNN terms at
https://docs.nvidia.com/deeplearning/cudnn/backend/v9.20.0/reference/eula.html.

## Package notices and source

* See ubuntu-sources.tsv in this directory for Ubuntu source packages,
  exact versions and source download pages. Use the linked release's
  source files including the Debian packaging and patches. Ubuntu package
  notices are in /usr/share/doc and /usr/local/share/jev-runtime/licenses.
* python-sources.tsv lists Python package releases and source links.
  See the license and notices in the corresponding .dist-info directories
  under /opt/flide/lib/python3.11/site-packages, /opt/onejev/kernels,
  /opt/onejev/deps and /usr/local/lib/python3.10/dist-packages.
  Python's license is at /opt/flide/lib/python3.11/LICENSE.txt. Interpreter
  paths were relocated for use in this image.
* See /opt/onejev/upstream/LICENSE for the bundled OneJev components.
  Flide includes its own LICENSE and THIRD_PARTY_NOTICES in its .dist-info
  directory. The release inventory in the companion repository lists exact
  package and license paths and checksums.
* For any unavailable corresponding source or notice, contact the
  distributor through https://github.com/plutoyow/APT-Jev-Harness/issues.
