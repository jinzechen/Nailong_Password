#!/bin/bash
# 手工构建（无 Gradle）：kotlinc -> d8 -> aapt2 -> zipalign -> apksigner
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$HOME/workspace/android-tools"
JAVA="$TOOLS/jre/bin/java"; KEYTOOL="$TOOLS/jre/bin/keytool"
ANDROID_JAR="$TOOLS/android-34/android.jar"; BT="$TOOLS/android-14"
OUT="$ROOT/out"; mkdir -p "$OUT/classes" "$OUT/dex"
"$BT/aapt2" compile --dir "$ROOT/app/src/main/res" -o "$OUT/res.zip"
"$BT/aapt2" link --manifest "$ROOT/app/src/main/AndroidManifest.xml" -I "$ANDROID_JAR" \
  --min-sdk-version 26 --target-sdk-version 34 -o "$OUT/unsigned.apk" "$OUT/res.zip"
rm -rf "$OUT/classes"; mkdir -p "$OUT/classes"
find "$ROOT/app/src/main/java" -name '*.kt' > "$OUT/kt.txt"
JAVA_HOME="$TOOLS/jre" "$TOOLS/kotlinc/bin/kotlinc" -jvm-target 1.8 -no-stdlib \
  -classpath "$ANDROID_JAR:$TOOLS/kotlinc/lib/kotlin-stdlib.jar" \
  -d "$OUT/classes" @"$OUT/kt.txt"
rm -rf "$OUT/dex"; mkdir -p "$OUT/dex"
"$JAVA" -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 --release --lib "$ANDROID_JAR" \
  --min-api 26 --output "$OUT/dex" $(find "$OUT/classes" -name '*.class') \
  "$TOOLS/kotlinc/lib/kotlin-stdlib.jar"
(cd "$OUT/dex" && zip -q "$OUT/unsigned.apk" classes.dex)
"$BT/zipalign" -p -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
if [ ! -f "$OUT/release.keystore" ]; then
  "$KEYTOOL" -genkeypair -keystore "$OUT/release.keystore" -alias nailong \
    -keyalg RSA -keysize 2048 -validity 10000 -storepass android -keypass android \
    -dname "CN=Nailong Password, O=jinzechen" >/dev/null 2>&1
fi
APK="$OUT/nailong-password-0.2.4.apk"
"$JAVA" -jar "$BT/lib/apksigner.jar" sign --ks "$OUT/release.keystore" \
  --ks-pass pass:android --key-pass pass:android --out "$APK" "$OUT/aligned.apk"
"$JAVA" -jar "$BT/lib/apksigner.jar" verify "$APK" && echo SIGN_OK
ls -lh "$APK"; sha256sum "$APK"
