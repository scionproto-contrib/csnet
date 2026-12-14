add_executable(ping ping.c)
target_link_libraries(ping PRIVATE scion)
target_include_directories(ping PRIVATE ${PROJECT_SOURCE_DIR}/lib)

add_executable(traceroute traceroute.c)
target_link_libraries(traceroute PRIVATE scion)
target_include_directories(traceroute PRIVATE ${PROJECT_SOURCE_DIR}/lib)

# tests
add_test(NAME ping_different_as COMMAND ping -c 3 -t ../topology/topology.json 2-ff00:0:222,fd00:f00d:cafe::7f00:55)
set_tests_properties(ping_different_as PROPERTIES
        FIXTURES_REQUIRED network_and_hosts_fixture
        LABELS "e2e"
)

add_test(NAME ping_same_as COMMAND ping -c 3 -t ../topology/topology.json 1-ff00:0:133,127.0.0.100)
set_tests_properties(ping_same_as PROPERTIES
        FIXTURES_REQUIRED network_and_hosts_fixture
        LABELS "e2e"
)

add_test(NAME traceroute_different_as
        COMMAND traceroute -t ../topology/topology.json 2-ff00:0:222,fd00:f00d:cafe::7f00:55)
set_tests_properties(traceroute_different_as PROPERTIES
        FIXTURES_REQUIRED network_and_hosts_fixture
        LABELS "e2e"
)

add_test(NAME traceroute_same_as COMMAND traceroute -t ../topology/topology.json 1-ff00:0:133,127.0.0.100)
set_tests_properties(traceroute_same_as PROPERTIES
        FIXTURES_REQUIRED network_and_hosts_fixture
        LABELS "e2e"
)

# install command-line tools
install(TARGETS ping traceroute)