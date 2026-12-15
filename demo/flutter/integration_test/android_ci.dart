// One app launch and VM connection for Android CI. Each scenario resets the demo.
// Keep this entry point out of *_test.dart discovery on other platforms.
import 'duress_flow_test.dart' as flow;
import 'unlock_timing_test.dart' as timing;

void main() {
  flow.main();
  timing.main();
}
