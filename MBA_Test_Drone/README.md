# MBA Test Drone

Research test application containing reachable Mixed Boolean-Arithmetic (MBA)
identities in real Dalvik bytecode.

- Package: `com.research.mbatest`
- App name: `MBA Test Drone`
- minSdk: 23
- targetSdk / compileSdk: 35
- Language: Java
- Build system: Gradle (Android Gradle Plugin 8.5.2, Gradle 8.7)

## MBA methods

| Method | Expression | Expected identity |
|---|---|---|
| `MbaTestDrone.mbaAddBasic(int,int)` | `(x ^ y) + 2 * (x & y)` | `x + y` |
| `MbaTestDrone.mbaComposed(int,int)` | composed identity with XOR/OR/AND/NOT/shift/sub neutral ops | `x + y` |
| `MbaTestDrone.mbaAddLiteralNeutral(int,int)` | literal-neutral variant | `x + y` |
| `MbaTestDrone.cleanAdd(int,int)` | `x + y` | clean control |
| `MbaTestDrone.guardedAdd(int,int,boolean)` | conditional dispatcher | `x + y` |
| `MbaTestDrone.mbaAddBranchGuarded(int,int,boolean)` | MBA on both sides of a branch guard | `x + y` |

All methods are called from `MbaTestDrone.runAll`, which is called from
`MainActivity.onCreate`. A debug build is used with shrinking/minification
disabled, but the methods also have explicit ProGuard keep rules.

## Build

Install JDK 17 and Android SDK platform 35 + build-tools 35.0.0, then:

```bash
export JAVA_HOME=/path/to/jdk-17
export ANDROID_HOME=/path/to/android-sdk
./gradlew :app:assembleDebug
```

The APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

A `local.properties` file is intentionally not included. Create one for your
machine:

```properties
sdk.dir=/path/to/android-sdk
```
