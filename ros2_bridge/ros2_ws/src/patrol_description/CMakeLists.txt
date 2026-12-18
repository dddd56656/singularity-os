cmake_minimum_required(VERSION 3.8)
project(patrol_description)

find_package(ament_cmake REQUIRED)

install(DIRECTORY urdf launch rviz
  DESTINATION share/${PROJECT_NAME}
)

if(BUILD_TESTING)
  find_package(ament_lint_auto REQUIRED)
  set(ament_lint_auto_copyright_found TRUE)
  ament_lint_auto_find_test_dependencies()
endif()

ament_package()
