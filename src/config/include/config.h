/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef HCONFIG_H
#define HCONFIG_H

#define CSYSCHECK     0000000004
#define CROOTCHECK    0000000010
#define CLOCALFILE    0000000040
#define CCLIENT       0000000200
#define CAGENT_CONFIG 0000010000
#define CWMODULE      0000200000
#define CLGCSOCKET    0010000000
#define ATAMPERING    0200000000

#define MAX_NEEDED_TAGS 4

#define BITMASK(modules)   (\
                            (modules & CSYSCHECK     ) | (modules & CROOTCHECK    ) |\
                            (modules & CLOCALFILE    ) | (modules & CCLIENT       ) |\
                            (modules & CAGENT_CONFIG ) | (modules & CWMODULE      ) |\
                            (modules & CLGCSOCKET    ) )



#include "os_xml.h"
#include "wazuh_db-config.h"
#include "time.h"

/* Main function to read the config */
int ReadConfig(int modules, const char *cfgfile, void *d1, void *d2);
void PrintErrorAcordingToModules(int modules, const char *cfgfile);

#ifndef CLIENT
/* Readers of the effective document (/etc/wazuh-manager/wazuh-manager.conf, see mconf-config.h): the cJSON
 * argument is the section returned by w_mconf_section(); NULL/absent keys keep the caller defaults.
 * File-scope forward declaration: a `struct` first named inside a prototype would have prototype scope. */
struct cJSON;
int Read_Global_JSON(const struct cJSON *global, void *configp);
int Read_Remote_JSON(const struct cJSON *remote, void *d1);
#endif
int Read_Syscheck(const OS_XML *xml, XML_NODE node, void *d1, void *d2);
int Read_Rootcheck(XML_NODE node, void *d1, void *d2);
int Read_Localfile(XML_NODE node, void *d1, void *d2);
int Read_Agent(const OS_XML *xml, XML_NODE node, void *d1, void *d2);
int Read_Legacy_Client(const OS_XML *xml, XML_NODE node, void *d1, void *d2);
/* Once the whole file is read: the manager the legacy <client> blocks name, unless <agent>
 * set one (legacy-client-manager.c). d1 is the agent configuration. */
int Settle_Legacy_Client(void *d1);
int Read_WModule(const OS_XML *xml, xml_node *node, void *d1, void *d2);
int Read_SCA(const OS_XML *xml, xml_node *node, void *d1, void *d2);
int Read_ContainerSecurityImages(const OS_XML *xml, xml_node *node, void *d1, void *d2);
int Read_AGENT_INFO(const OS_XML* xml, xml_node* node, void* d1);
#if defined(__linux__) && defined(CLIENT)
/**
 * @brief Read the <container_security> block
 *
 * Reads the modulesd half: one <container_instances> block per runtime
 * integration, each discriminated by its <type> (docker/kubernetes), plus the
 * <syscollector> block that scopes the container inventory pass. The <syscheck>
 * block of the same section belongs to syscheckd and is stepped over here.
 *
 * Declared under the same guard as its definition: the module is agent-only
 * and Linux-only, like the container runtimes it enriches from.
 *
 * @param xml XML object
 * @param node XML node to analyze
 * @param d1 Wazuh modules list
 */
int Read_ContainerSecurity(const OS_XML* xml, xml_node* node, void* d1);

/**
 * @brief Read the <syscheck> block of <container_security>
 *
 * The syscheckd half of the same section. Both daemons dispatch on the
 * <container_security> element and each parses only its own children, so one
 * operator-facing block configures a feature that spans two processes.
 *
 * @param xml XML object
 * @param node XML node to analyze
 * @param d1 Syscheck configuration structure
 */
int Read_ContainerSecuritySyscheck(const OS_XML* xml, xml_node* node, void* d1);
#endif

/**
 * @brief Read the <agent> block as it arrives through the centralized configuration
 * @param xml XML object
 * @param node XML node to analyze
 * @param d1 Agent configuration structure
 */
int Read_Agent_Shared(const OS_XML *xml, XML_NODE node, void *d1);

/**
 * @brief Read the configuration for Google Cloud Pub/Sub
 * @param xml XML object
 * @param node XML node to analyze
 * @param d1 Pub/Sub configuration structure
 * @param d2 Agent configuration validation flag
 */
int Read_GCP_pubsub(const OS_XML *xml, xml_node *node, void *d1, void *d2);

/**
 * @brief Read the configuration for a Google Cloud bucket
 * @param xml XML object
 * @param node XML node to analyze
 * @param d1 Bucket configuration structure
 * @param d2 Agent configuration validation flag
 */
int Read_GCP_bucket(const OS_XML *xml, xml_node *node, void *d1, void *d2);

#ifndef WIN32
#ifndef CLIENT
int Read_Authd_JSON(const struct cJSON *auth, void *d1);
#endif
#endif
int Read_LogCollecSocket(XML_NODE node, void *d1, void *d2);
#ifndef CLIENT
/* Readers of the effective document (/etc/wazuh-manager/wazuh-manager.conf, see mconf-config.h) used by modulesd:
 * `vulnerability-detection` (d1 = wmodule **; a NULL section creates no module) and `indexer` (sets
 * indexer_config; a NULL section or an empty host list leaves it NULL). */
int Read_Vulnerability_Detection_JSON(const struct cJSON *vd, void *d1);
int Read_Indexer_JSON(const struct cJSON *indexer);
#else
/* Agent only. A manager has no agent-upgrade module: it serves upgrades from the task manager, and
 * configures them in the `task-manager` section of the effective document. */
int Read_AgentUpgrade(const OS_XML *xml, xml_node *node, void *d1);
#endif

#if defined(WIN32) || defined(__linux__) || defined(__MACH__)
/**
 * @brief Read the configuration for GitHub module
 * @param xml XML object
 * @param node XML node to analyze
 * @param d1 github configuration structure
 * @param d2 Agent configuration validation flag
 */
int Read_Github(const OS_XML *xml, xml_node *node, void *d1, void *d2);

/**
 * @brief Read the configuration for Office365 module
 * @param xml XML object
 * @param node XML node to analyze
 * @param d1 office365 configuration structure
 * @param d2 Agent configuration validation flag
 */
int Read_Office365(const OS_XML *xml, xml_node *node, void *d1, void *d2);

/**
 * @brief Read the configuration for MS Graph module
 * @param xml XML object
 * @param node XML node to analyze
 * @param d1 ms_graph configuration structure
 * @param d2 Agent configuration validation flag
 */
int Read_MS_Graph(const OS_XML *xml, xml_node *node, void *d1, void *d2);
#endif

/* Verifies that the configuration for Syscheck is correct. Return 0 on success or -1 on error.  */
int Test_Syscheck(const char * path);

/* Verifies that the configuration for Rootcheck is correct. Return 0 on success or -1 on error.  */
int Test_Rootcheck(const char * path);

/* Verifies that the configuration for Localfile is correct. Return 0 on success or -1 on error.  */
int Test_Localfile(const char * path);

/**
 * @brief Take the number of reserved ("_"-prefixed) labels Read_Localfile() has skipped, and reset it.
 *
 * A reader skips such a label with a warning. The manager's verifier uses this count to refuse a group
 * configuration that carries one: agents whose reader predates the skip never finish reading it.
 *
 * @return Labels skipped since the previous call.
 */
unsigned int Localfile_TakeReservedLabels(void);

/* Verifies that the configuration for Client is correct. Return 0 on success or -1 on error.  */
int Test_Agent(const char * path);

/* Verifies that the configuration for ClientBuffer is correct. Return 0 on success or -1 on error.  */

/* Verifies that the configuration for Wodle is correct. Return 0 on success or -1 on error. */
int Test_WModule(const char * path);

/**
 * @brief Read the configuration for anti-tampering functionalities
 * @param node anti_tampering block configuration
 */
int Read_AntiTampering(XML_NODE node, void *d1);

#endif /* HCONFIG_H */
