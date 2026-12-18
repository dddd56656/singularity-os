cmake_minimum_required(VERSION 3.8)
project(patrol_navigation)

find_package(ament_cmake REQUIRED)

install(DIRECTORY cartographer slam_toolbox nav2 waypoints launch
  DESTINATION share/${PROJECT_NAME}
)

if(BUILD_TESTING)
  find_package(ament_lint_auto REQUIRED)
  set(ament_lint_auto_copyright_found TRUE)
  ament_lint_auto_find_test_dependencies()
endif()

ament_package()
