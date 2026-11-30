package io.duress.duress_demo;

import androidx.test.rule.ActivityTestRule;
import dev.flutter.plugins.integration_test.FlutterTestRunner;
import org.junit.Rule;
import org.junit.runner.RunWith;

/**
 * Runs integration_test/ as an Android instrumentation inside the app process, so it needs neither
 * `adb install` nor input injection:
 *   ./gradlew app:assembleAndroidTest
 *   ./gradlew app:assembleDebug -Ptarget=`pwd`/../integration_test/duress_flow_test.dart
 *   (install both APKs), then
 *   adb shell am instrument -w io.duress.duress_demo.test/androidx.test.runner.AndroidJUnitRunner
 */
@RunWith(FlutterTestRunner.class)
public class MainActivityTest {
    @Rule
    public ActivityTestRule<MainActivity> rule = new ActivityTestRule<>(MainActivity.class, true, false);
}
