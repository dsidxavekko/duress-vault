// One app launch and VM connection for CI, on Android and on the iOS simulator. Each scenario resets the demo.
// Keep this entry point out of *_test.dart discovery in local runs.
import 'duress_flow_test.dart' as flow;
import 'unlock_timing_test.dart' as timing;

void main() {
  flow.main();
  timing.main();
}
