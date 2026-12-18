#!/bin/bash
# 本地构建：需要 JDK 17、Android SDK（ANDROID_HOME，含 platforms;android-34 和 build-tools）、Gradle 8.9+
set -e
cd "$(dirname "$0")"
gradle assembleRelease
echo "APK: $(ls app/build/outputs/apk/release/*.apk)"
