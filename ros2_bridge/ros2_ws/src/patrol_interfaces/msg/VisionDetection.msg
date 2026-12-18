# Unified perception detection result (color beacon, floor line, QR, or AprilTag)
std_msgs/Header header

bool detected
# Detection type: none | color | line | qr | apriltag
string detection_type
# Semantic label (e.g. "red", "green", "blue", "yellow", QR text payload, or tag ID)
string label
float32 confidence

# Normalized image centroid in [-1.0, +1.0]: x (-1 left, +1 right), y (-1 top, +1 bottom)
float32 center_x_norm
float32 center_y_norm
float32 area_ratio

# Pixel bounding box
int32 bbox_x
int32 bbox_y
int32 bbox_w
int32 bbox_h
int32 image_width
int32 image_height
