# Maintainer: Adrian <adrian@mxlinux.org>
pkgname=mx-user
pkgver=${PKGVER:-26.11.1}
pkgrel=1
pkgdesc="Simple user configuration tool"
arch=('x86_64')
url="https://github.com/MX-Linux/mx-user"
license=('GPL3')
depends=('qt6-base' 'polkit' 'shadow')
makedepends=('cmake' 'ninja' 'qt6-tools')
source=()
sha256sums=()

build() {
    cmake -S "${startdir}" -G Ninja \
        -B "${srcdir}/build" \
        -DCMAKE_BUILD_TYPE=Release \
        -DHELPER_INSTALL_DIR=/usr/lib/mx-user \
        -DCMAKE_INSTALL_PREFIX=/usr \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
        -DENABLE_ZXCVBN=OFF \
        -DBUILD_FOR_ARCH=ON \
        -DPROJECT_VERSION_OVERRIDE="${pkgver}"

    cmake --build "${srcdir}/build" --parallel
}

package() {
    cd "${startdir}"

    install -Dm755 "${srcdir}/build/mx-user" "${pkgdir}/usr/bin/mx-user"

    # No error suppression: a glob that matched nothing must fail the build
    # rather than ship a package without translations.
    install -Dm644 -t "${pkgdir}/usr/share/mx-user/locale/" "${srcdir}/build"/*.qm

    install -dm755 "${pkgdir}/usr/lib/mx-user"
    install -Dm755 "${srcdir}/build/helper" "${pkgdir}/usr/lib/mx-user/helper"

    install -Dm644 "${srcdir}/build/org.mxlinux.pkexec.mx-user-helper.policy" \
        "${pkgdir}/usr/share/polkit-1/actions/org.mxlinux.pkexec.mx-user-helper.policy"

    install -Dm644 mx-user.desktop "${pkgdir}/usr/share/applications/mx-user.desktop"
    install -Dm644 debian/mx-user.1 "${pkgdir}/usr/share/man/man1/mx-user.1"

    install -Dm644 icons/mx-user.png "${pkgdir}/usr/share/icons/hicolor/64x64/apps/mx-user.png"
    install -Dm644 icons/mx-user.svg "${pkgdir}/usr/share/icons/hicolor/scalable/apps/mx-user.svg"

    install -dm755 "${pkgdir}/usr/share/doc/mx-user"
    if [ -d help ]; then
        cp -r help/* "${pkgdir}/usr/share/doc/mx-user/" 2>/dev/null || true
    fi

    # Install changelog
    if [ -f debian/changelog ]; then
        gzip -c debian/changelog > "${pkgdir}/usr/share/doc/mx-user/changelog.gz"
    fi

    install -Dm644 LICENSE "${pkgdir}/usr/share/licenses/${pkgname}/LICENSE"
}
