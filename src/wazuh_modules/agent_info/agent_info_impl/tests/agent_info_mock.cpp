#include "agent_info.h"

#include <string>

// Configurable mock value for cluster_name
static std::string g_mock_cluster_name = "test_cluster";

void mock_set_cluster_name(const std::string& name)
{
    g_mock_cluster_name = name;
}

const char* agent_info_get_cluster_name()
{
    return g_mock_cluster_name.c_str();
}

// Startup handshake groups cache; empty by default so tests read merged.mg
static std::string g_mock_agent_groups;

void mock_set_agent_groups(const std::string& groups)
{
    g_mock_agent_groups = groups;
}

const char* agent_info_get_agent_groups()
{
    return g_mock_agent_groups.c_str();
}

void agent_info_clear_agent_groups()
{
    g_mock_agent_groups.clear();
}
