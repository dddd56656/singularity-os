# Unified robot status message (superset of OriginBot OriginbotStatus.msg)
std_msgs/Header header

# Current operational mode:
# idle | manual | teleop | patrolling | inspecting | visual_track | paused | emergency_stop | return_home | error
string mode

# OriginBot-compatible hardware telemetry
float32 battery_voltage
float32 battery_percent
bool buzzer_on
bool led_on

# Safety & motion status
bool estop_active
bool obstacle_blocked
float32 min_obstacle_dist
float32 linear_velocity
float32 angular_velocity

# Mission tracking
int32 current_waypoint_index
string active_target
