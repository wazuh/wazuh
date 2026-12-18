/*
 * Wazuh Module Configuration
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "wmodules.h"

static const char *XML_NAME = "name";

// Deprecated modules and their corresponding informational messages
static const struct {
    const char *name;
    const char *message;
} DEPRECATED_MODULES[] = {
    { "cis-cat",   "The 'cis-cat' module is deprecated. Use the SCA module instead." },
    { "osquery",   "The 'osquery' module is deprecated. Use the Syscollector module instead." },
    { "open-scap", "The 'open-scap' module is deprecated. Use the SCA module instead." },
};

#define DEPRECATED_MODULES_COUNT (sizeof(DEPRECATED_MODULES) / sizeof(DEPRECATED_MODULES[0]))

const char *wm_config_logtag(const char *tag) {
#ifdef CLIENT
    return tag;
#else
    static char buffer[OS_SIZE_256];
    const size_t prefix_len = strlen(ARGV0);

    if (tag == NULL || __local_name == NULL || strcmp(__local_name, ARGV0) == 0 ||
        strncmp(tag, ARGV0, prefix_len) != 0) {
        return tag;
    }

    snprintf(buffer, sizeof(buffer), "%s%s", __local_name, tag + prefix_len);
    return buffer;
#endif
}

// Read wodle element

int Read_WModule(const OS_XML *xml, xml_node *node, void *d1, void *d2)
{
    wmodule **wmodules = (wmodule**)d1;
    int agent_cfg = d2 ? *(int *)d2 : 0;
    wmodule *cur_wmodule;
    xml_node **children = NULL;
    wmodule *cur_wmodule_exists;

    if (!node->attributes[0]) {
        merror("No such attribute '%s' at module.", XML_NAME);
        return OS_INVALID;
    }

    if (strcmp(node->attributes[0], XML_NAME)) {
        merror("Module attribute is not '%s'", XML_NAME);
        return OS_INVALID;
    }

    // Allocate memory
    if ((cur_wmodule = *wmodules)) {
        cur_wmodule_exists = *wmodules;
        int found = 0;

        while (cur_wmodule_exists) {
            if(cur_wmodule_exists->tag) {
                if(strcmp(cur_wmodule_exists->tag,node->values[0]) == 0) {
                    cur_wmodule = cur_wmodule_exists;
                    found = 1;
                    break;
                }
            }
            cur_wmodule_exists = cur_wmodule_exists->next;
        }

        if(!found) {
            while (cur_wmodule->next)
                cur_wmodule = cur_wmodule->next;

            os_calloc(1, sizeof(wmodule), cur_wmodule->next);
            cur_wmodule = cur_wmodule->next;
        }
    } else
        *wmodules = cur_wmodule = calloc(1, sizeof(wmodule));

    if (!cur_wmodule) {
        merror(MEM_ERROR, errno, strerror(errno));
        return (OS_INVALID);
    }

    // Get children
    if (children = OS_GetElementsbyNode(xml, node), !children) {
        mdebug1("Empty configuration for module '%s'", node->values[0]);
    }

    // Select module by name
    if (!strcmp(node->values[0], WM_SYS_CONTEXT.name)) {
#ifdef CLIENT
        if (wm_syscollector_read(xml, children, cur_wmodule) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
#else
        if (agent_cfg) {
            if (wm_syscollector_read(xml, children, cur_wmodule) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        } else {
            mwarn("The '%s' module only works for the agent", node->values[0]);
        }
#endif
    }
#ifdef CLIENT
    else if (!strcmp(node->values[0], WM_COMMAND_CONTEXT.name)) {
        if (wm_command_read(children, cur_wmodule, agent_cfg) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
    }
#else
    else if (!strcmp(node->values[0], WM_COMMAND_CONTEXT.name)) {
        if (agent_cfg) {
            if (wm_command_read(children, cur_wmodule, agent_cfg) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        } else {
            mwarn("The '%s' module only works for the agent", node->values[0]);
        }
    }
#endif
    else if (!strcmp(node->values[0], WM_AWS_CONTEXT.name) || !strcmp(node->values[0], "aws-cloudtrail")) {
#ifndef WIN32
#ifdef CLIENT
        if (!strcmp(node->values[0], "aws-cloudtrail")) mwarn("Module name 'aws-cloudtrail' is deprecated. Change it to '%s'", WM_AWS_CONTEXT.name);
        if (wm_aws_read(xml, children, cur_wmodule) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
#else
        if (agent_cfg) {
            if (wm_aws_read(xml, children, cur_wmodule) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        } else {
            mwarn("The '%s' module only works for the agent", node->values[0]);
        }
#endif
#else
        mwarn("The '%s' module is not available on Windows systems. Ignoring.", node->values[0]);
#endif
    } else if (!strcmp(node->values[0], "docker-listener")) {
#ifndef WIN32
#ifdef CLIENT
        if (wm_docker_read(children, cur_wmodule) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
#else
        if (agent_cfg) {
            if (wm_docker_read(children, cur_wmodule) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        } else {
            mwarn("The '%s' module only works for the agent", node->values[0]);
        }
#endif
#else
        mwarn("The '%s' module is not available on Windows systems. Ignoring it.", node->values[0]);
#endif
    }
#ifndef WIN32
#ifdef CLIENT
    else if (!strcmp(node->values[0], WM_AZURE_CONTEXT.name)) {
        if (wm_azure_read(xml, children, cur_wmodule) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
    }
#else
    else if (!strcmp(node->values[0], WM_AZURE_CONTEXT.name)) {
        if (agent_cfg) {
            if (wm_azure_read(xml, children, cur_wmodule) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        } else {
            mwarn("The '%s' module only works for the agent", node->values[0]);
        }
    }
#endif
#endif
    else {
        if (!strcmp(node->values[0], VU_WM_NAME)) {
            minfo("The '%s' module only works for the manager", node->values[0]);
        } else {
            const char *deprecated_message = NULL;

            for (size_t i = 0; i < DEPRECATED_MODULES_COUNT; i++) {
                if (!strcmp(node->values[0], DEPRECATED_MODULES[i].name)) {
                    deprecated_message = DEPRECATED_MODULES[i].message;
                    break;
                }
            }

            if (deprecated_message) {
                minfo("%s", deprecated_message);
            } else {
                mwarn("Unknown module '%s'", node->values[0]);
            }
        }
    }

    OS_ClearNode(children);
    return 0;
}

int Read_SCA(const OS_XML *xml, xml_node *node, void *d1, void *d2)
{
    wmodule **wmodules = (wmodule**)d1;
    int agent_cfg = d2 ? *(int *)d2 : 0;
    wmodule *cur_wmodule;
    xml_node **children = NULL;
    wmodule *cur_wmodule_exists;

    // Allocate memory
    if ((cur_wmodule = *wmodules)) {
        cur_wmodule_exists = *wmodules;
        int found = 0;

        while (cur_wmodule_exists) {
            if(cur_wmodule_exists->tag) {
                if(strcmp(cur_wmodule_exists->tag,node->element) == 0) {
                    cur_wmodule = cur_wmodule_exists;
                    found = 1;
                    break;
                }
            }
            cur_wmodule_exists = cur_wmodule_exists->next;
        }

        if(!found) {
            while (cur_wmodule->next)
                cur_wmodule = cur_wmodule->next;

            os_calloc(1, sizeof(wmodule), cur_wmodule->next);
            cur_wmodule = cur_wmodule->next;
        }
    } else
        *wmodules = cur_wmodule = calloc(1, sizeof(wmodule));

    if (!cur_wmodule) {
        merror(MEM_ERROR, errno, strerror(errno));
        return (OS_INVALID);
    }

    // Get children
    if (children = OS_GetElementsbyNode(xml, node), !children) {
        mdebug1("Empty configuration for module '%s'", node->element);
    }

    //Policy Monitoring Module
    if (!strcmp(node->element, WM_SCA_CONTEXT.name)) {
#ifdef CLIENT
        if (wm_sca_read(xml,children, cur_wmodule, agent_cfg) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
#else
        if (agent_cfg) {
            if (wm_sca_read(xml,children, cur_wmodule, 1) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        }
#endif
    }
    OS_ClearNode(children);
    return 0;
}

/* The images module is the one wmodule an <images> section feeds. Repeated sections, in ossec.conf
 * and in agent.conf, reach the same one. */
static wmodule *get_container_images_module(wmodule **wmodules)
{
    wmodule *cur_wmodule = *wmodules;

    while (cur_wmodule) {
        if (cur_wmodule->tag && strcmp(cur_wmodule->tag, WM_CONTAINER_IMAGES_CONTEXT.name) == 0) {
            return cur_wmodule;
        }

        if (!cur_wmodule->next) {
            break;
        }

        cur_wmodule = cur_wmodule->next;
    }

    if (cur_wmodule) {
        os_calloc(1, sizeof(wmodule), cur_wmodule->next);
        return cur_wmodule->next;
    }

    os_calloc(1, sizeof(wmodule), *wmodules);
    return *wmodules;
}

/* Reads the <images> section of <container_security>. The children runtime security reads belong to it
 * and are stepped over (it only runs on Linux agents and parses its own half of the element); any other
 * child is reported as an unknown tag, except on a Linux agent where the runtime reader reports it. */
int Read_ContainerSecurityImages(const OS_XML *xml, xml_node *node, void *d1, void *d2)
{
    wmodule **wmodules = (wmodule**)d1;
    int agent_cfg = d2 ? *(int *)d2 : 0;
#ifdef CLIENT
    (void)agent_cfg;
#endif
#ifdef __linux__
    const bool runtime_supported = true;
#else
    const bool runtime_supported = false;
#endif
#if defined(__linux__) && defined(CLIENT)
    const bool runtime_reads = true;
#else
    const bool runtime_reads = false;
#endif
    xml_node **children = OS_GetElementsbyNode(xml, node);
    int retval = 0;

    if (!children) {
        return 0;
    }

    for (int i = 0; children[i]; i++) {
        wmodule *cur_wmodule;
        xml_node **images = NULL;
        int first_reference;

        if (!children[i]->element) {
            merror(XML_ELEMNULL);
            retval = OS_INVALID;
            break;
        }

        if (strcmp(children[i]->element, "images") != 0) {
            wm_container_images_skip_security_tag(children[i]->element, runtime_supported, runtime_reads);
            continue;
        }

        cur_wmodule = get_container_images_module(wmodules);
        images = OS_GetElementsbyNode(xml, children[i]);
        first_reference = cur_wmodule->data ? ((wm_container_images_t *)cur_wmodule->data)->references_count : 0;
#ifdef CLIENT
        if (wm_container_images_read(xml, images, cur_wmodule) < 0) {
            retval = OS_INVALID;
        } else {
            wm_container_images_bind_local(xml, children, cur_wmodule->data, first_reference);
        }
#else
        // The manager does not run the module, but it must still validate a block pushed
        // through a shared agent.conf instead of accepting it and letting the agent be
        // the one to reject it.
        if (agent_cfg) {
            if (wm_container_images_read(xml, images, cur_wmodule) < 0) {
                retval = OS_INVALID;
            } else {
                wm_container_images_bind_local(xml, children, cur_wmodule->data, first_reference);
            }
        }
#endif
        OS_ClearNode(images);

        if (retval == OS_INVALID) {
            break;
        }
    }

    OS_ClearNode(children);
    return retval;
}

int Read_AGENT_INFO(const OS_XML* xml, xml_node* node, void* d1)
{
    mdebug1("Read_AGENT_INFO: Starting to read configuration for node '%s'", node->element);

    wmodule** wmodules = (wmodule**)d1;
    wmodule* cur_wmodule;
    xml_node** children = NULL;
    wmodule* cur_wmodule_exists;

    // Allocate memory
    if ((cur_wmodule = *wmodules))
    {
        mdebug2("Read_AGENT_INFO: Existing wmodules found, checking for duplicates");
        cur_wmodule_exists = *wmodules;
        int found = 0;

        while (cur_wmodule_exists)
        {
            if (cur_wmodule_exists->tag)
            {
                if (strcmp(cur_wmodule_exists->tag, node->element) == 0)
                {
                    mdebug2("Read_AGENT_INFO: Found existing module with tag '%s', reusing it", node->element);
                    cur_wmodule = cur_wmodule_exists;
                    found = 1;
                    break;
                }
            }
            cur_wmodule_exists = cur_wmodule_exists->next;
        }

        if (!found)
        {
            mdebug2("Read_AGENT_INFO: No existing module found, creating new module");
            while (cur_wmodule->next) cur_wmodule = cur_wmodule->next;

            os_calloc(1, sizeof(wmodule), cur_wmodule->next);
            cur_wmodule = cur_wmodule->next;
        }
    }
    else
    {
        mdebug2("Read_AGENT_INFO: No wmodules exist, allocating first module");
        *wmodules = cur_wmodule = calloc(1, sizeof(wmodule));
    }

    if (!cur_wmodule)
    {
        merror(MEM_ERROR, errno, strerror(errno));
        return (OS_INVALID);
    }

    mdebug2("Read_AGENT_INFO: Successfully allocated/retrieved wmodule");

    // Get children
    if (children = OS_GetElementsbyNode(xml, node), !children)
    {
        mdebug1("Empty configuration for module '%s'", node->element);
    }
    else
    {
        mdebug2("Read_AGENT_INFO: Found child elements for module '%s'", node->element);
    }

    // Agent Info Module
    if (!strcmp(node->element, WM_AGENT_INFO_CONTEXT.name))
    {
        mdebug1("Read_AGENT_INFO: Calling wm_agent_info_read for module '%s'", node->element);
        if (wm_agent_info_read(xml, children, cur_wmodule) < 0)
        {
            merror("Read_AGENT_INFO: Failed to read agent info configuration");
            OS_ClearNode(children);
            return OS_INVALID;
        }
        mdebug1("Read_AGENT_INFO: Successfully read agent info configuration");
    }

    OS_ClearNode(children);
    mdebug1("Read_AGENT_INFO: Completed reading configuration for node '%s'", node->element);
    return 0;
}

int Read_GCP_pubsub(const OS_XML *xml, xml_node *node, void *d1, void *d2) {
    wmodule **wmodules = (wmodule**)d1;
    int agent_cfg = d2 ? *(int *)d2 : 0;
#ifdef CLIENT
    (void)agent_cfg;
#endif
    wmodule *cur_wmodule;
    xml_node **children = NULL;
    wmodule *cur_wmodule_exists;

    // Allocate memory
    if ((cur_wmodule = *wmodules)) {
        cur_wmodule_exists = *wmodules;

        while (cur_wmodule_exists) {
            if(cur_wmodule_exists->tag) {
                if(strcmp(cur_wmodule_exists->tag,node->element) == 0) {
                    cur_wmodule = cur_wmodule_exists;
                    break;
                }
            }

            if (cur_wmodule_exists->next == NULL) {
                cur_wmodule = cur_wmodule_exists;

                os_calloc(1, sizeof(wmodule), cur_wmodule->next);
                cur_wmodule = cur_wmodule->next;
                break;
            }

            cur_wmodule_exists = cur_wmodule_exists->next;
        }
    } else {
        os_calloc(1, sizeof(wmodule), cur_wmodule);
        *wmodules = cur_wmodule;
    }

    if (!cur_wmodule) {
        merror(MEM_ERROR, errno, strerror(errno));
        return (OS_INVALID);
    }

    // Get children
    if (children = OS_GetElementsbyNode(xml, node), !children) {
        mdebug1("Empty configuration for module '%s'", node->element);
    }

    //Google Cloud module
    if (!strcmp(node->element, WM_GCP_PUBSUB_CONTEXT.name)) {
#ifdef CLIENT
#ifndef WIN32
        if (wm_gcp_pubsub_read(children, cur_wmodule) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
#else
        mwarn("The '%s' module is not available on Windows systems. Ignoring it.", node->element);
#endif
#else
        if (agent_cfg) {
            if (wm_gcp_pubsub_read(children, cur_wmodule) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        } else {
            mwarn("The '%s' module only works for the agent", node->element);
        }
#endif
    }

    OS_ClearNode(children);
    return 0;
}

int Read_GCP_bucket(const OS_XML *xml, xml_node *node, void *d1, void *d2) {
    wmodule **wmodules = (wmodule**)d1;
    int agent_cfg = d2 ? *(int *)d2 : 0;
#ifdef CLIENT
    (void)agent_cfg;
#endif
    wmodule *cur_wmodule;
    xml_node **children = NULL;
    wmodule *cur_wmodule_exists;

    // Allocate memory
    if ((cur_wmodule = *wmodules)) {
        cur_wmodule_exists = *wmodules;

        while (cur_wmodule_exists) {
            if(cur_wmodule_exists->tag) {
                if(strcmp(cur_wmodule_exists->tag,node->element) == 0) {
                    cur_wmodule = cur_wmodule_exists;
                    break;
                }
            }

            if (cur_wmodule_exists->next == NULL) {
                cur_wmodule = cur_wmodule_exists;

                os_calloc(1, sizeof(wmodule), cur_wmodule->next);
                cur_wmodule = cur_wmodule->next;
                break;
            }

            cur_wmodule_exists = cur_wmodule_exists->next;
        }
    } else {
        os_calloc(1, sizeof(wmodule), cur_wmodule);
        *wmodules = cur_wmodule;
    }

    if (!cur_wmodule) {
        merror(MEM_ERROR, errno, strerror(errno));
        return (OS_INVALID);
    }

    // Get children
    if (children = OS_GetElementsbyNode(xml, node), !children) {
        mdebug1("Empty configuration for module '%s'", node->element);
    }

    //Google Cloud module
    if (!strcmp(node->element, WM_GCP_BUCKET_CONTEXT.name)) {
#ifdef CLIENT
#ifndef WIN32
        if (wm_gcp_bucket_read(xml, children, cur_wmodule) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
#else
        mwarn("The '%s' module is not available on Windows systems. Ignoring it.", node->element);
#endif
#else
        if (agent_cfg) {
            if (wm_gcp_bucket_read(xml, children, cur_wmodule) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        } else {
            mwarn("The '%s' module only works for the agent", node->element);
        }
#endif
    }

    OS_ClearNode(children);
    return 0;
}

/* Agent only. There is no agent-upgrade module on a manager -- upgrades are served by the task
 * manager, which reads their settings from the `task-manager` section of the effective document
 * (etc/wazuh-manager.conf) rather than through any XML reader. */
#ifdef CLIENT
int Read_AgentUpgrade(const OS_XML *xml, xml_node *node, void *d1) {
    wmodule **wmodules = (wmodule**)d1;
    wmodule *cur_wmodule;
    xml_node **children = NULL;
    wmodule *cur_wmodule_exists;

    // Allocate memory
    if ((cur_wmodule = *wmodules)) {
        cur_wmodule_exists = *wmodules;

        while (cur_wmodule_exists) {
            if(cur_wmodule_exists->tag) {
                if(strcmp(cur_wmodule_exists->tag,node->element) == 0) {
                    cur_wmodule = cur_wmodule_exists;
                    break;
                }
            }

            if (cur_wmodule_exists->next == NULL) {
                cur_wmodule = cur_wmodule_exists;

                os_calloc(1, sizeof(wmodule), cur_wmodule->next);
                cur_wmodule = cur_wmodule->next;
                break;
            }

            cur_wmodule_exists = cur_wmodule_exists->next;
        }
    } else {
        os_calloc(1, sizeof(wmodule), cur_wmodule);
        *wmodules = cur_wmodule;
    }

    if (!cur_wmodule) {
        merror(MEM_ERROR, errno, strerror(errno));
        return (OS_INVALID);
    }

    // Get children
    if (children = OS_GetElementsbyNode(xml, node), !children) {
        mdebug1("Empty configuration for module '%s'", node->element);
    }

    //Agent Upgrade module
    if (!strcmp(node->element, WM_AGENT_UPGRADE_CONTEXT.name)) {
        if (wm_agent_upgrade_read(xml, children, cur_wmodule) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
    }

    OS_ClearNode(children);
    return 0;
}
#endif


#if defined(WIN32) || defined(__linux__) || defined(__MACH__)
int Read_Github(const OS_XML *xml, xml_node *node, void *d1, void *d2) {
    wmodule **wmodules = (wmodule**)d1;
    int agent_cfg = d2 ? *(int *)d2 : 0;
#ifdef CLIENT
    (void)agent_cfg;
#endif
    wmodule *cur_wmodule;
    xml_node **children = NULL;
    wmodule *cur_wmodule_exists;

    // Allocate memory
    if ((cur_wmodule = *wmodules)) {
        cur_wmodule_exists = *wmodules;

        while (cur_wmodule_exists) {
            if(cur_wmodule_exists->tag) {
                if(strcmp(cur_wmodule_exists->tag,node->element) == 0) {
                    cur_wmodule = cur_wmodule_exists;
                    break;
                }
            }

            if (cur_wmodule_exists->next == NULL) {
                cur_wmodule = cur_wmodule_exists;

                os_calloc(1, sizeof(wmodule), cur_wmodule->next);
                cur_wmodule = cur_wmodule->next;
                break;
            }

            cur_wmodule_exists = cur_wmodule_exists->next;
        }
    } else {
        os_calloc(1, sizeof(wmodule), cur_wmodule);
        *wmodules = cur_wmodule;
    }

    if (!cur_wmodule) {
        merror(MEM_ERROR, errno, strerror(errno));
        return (OS_INVALID);
    }

    // Get children
    if (children = OS_GetElementsbyNode(xml, node), !children) {
        mdebug1("Empty configuration for module '%s'", node->element);
    }

    //GitHub module
    if (!strcmp(node->element, WM_GITHUB_CONTEXT.name)) {
#ifdef CLIENT
        if (wm_github_read(xml, children, cur_wmodule) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
#else
        if (agent_cfg) {
            if (wm_github_read(xml, children, cur_wmodule) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        } else {
            mwarn("The '%s' module only works for the agent", node->element);
        }
#endif
    }

    OS_ClearNode(children);
    return 0;
}

int Read_Office365(const OS_XML *xml, xml_node *node, void *d1, void *d2) {
    wmodule **wmodules = (wmodule**)d1;
    int agent_cfg = d2 ? *(int *)d2 : 0;
#ifdef CLIENT
    (void)agent_cfg;
#endif
    wmodule *cur_wmodule;
    xml_node **children = NULL;
    wmodule *cur_wmodule_exists;

    // Allocate memory
    if ((cur_wmodule = *wmodules)) {
        cur_wmodule_exists = *wmodules;

        while (cur_wmodule_exists) {
            if(cur_wmodule_exists->tag) {
                if(strcmp(cur_wmodule_exists->tag,node->element) == 0) {
                    cur_wmodule = cur_wmodule_exists;
                    break;
                }
            }

            if (cur_wmodule_exists->next == NULL) {
                cur_wmodule = cur_wmodule_exists;

                os_calloc(1, sizeof(wmodule), cur_wmodule->next);
                cur_wmodule = cur_wmodule->next;
                break;
            }

            cur_wmodule_exists = cur_wmodule_exists->next;
        }
    } else {
        os_calloc(1, sizeof(wmodule), cur_wmodule);
        *wmodules = cur_wmodule;
    }

    if (!cur_wmodule) {
        merror(MEM_ERROR, errno, strerror(errno));
        return (OS_INVALID);
    }

    // Get children
    if (children = OS_GetElementsbyNode(xml, node), !children) {
        mdebug1("Empty configuration for module '%s'", node->element);
    }

    //Office365 module
    if (!strcmp(node->element, WM_OFFICE365_CONTEXT.name)) {
#ifdef CLIENT
        if (wm_office365_read(xml, children, cur_wmodule) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
#else
        if (agent_cfg) {
            if (wm_office365_read(xml, children, cur_wmodule) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        } else {
            mwarn("The '%s' module only works for the agent", node->element);
        }
#endif
    }

    OS_ClearNode(children);
    return 0;
}

int Read_MS_Graph(const OS_XML *xml, xml_node *node, void *d1, void *d2) {
    wmodule **wmodules = (wmodule**)d1;
    int agent_cfg = d2 ? *(int *)d2 : 0;
#ifdef CLIENT
    (void)agent_cfg;
#endif
    wmodule *cur_wmodule;
    xml_node **children = NULL;
    wmodule *cur_wmodule_exists;

    // Allocate memory
    if ((cur_wmodule = *wmodules)) {
        cur_wmodule_exists = *wmodules;

        while (cur_wmodule_exists) {
            if (cur_wmodule_exists->tag) {
                if (strcmp(cur_wmodule_exists->tag,node->element) == 0) {
                    cur_wmodule = cur_wmodule_exists;
                    break;
                }
            }

            if (cur_wmodule_exists->next == NULL) {
                cur_wmodule = cur_wmodule_exists;

                os_calloc(1, sizeof(wmodule), cur_wmodule->next);
                cur_wmodule = cur_wmodule->next;
                break;
            }

            cur_wmodule_exists = cur_wmodule_exists->next;
        }
    } else {
        os_calloc(1, sizeof(wmodule), cur_wmodule);
        *wmodules = cur_wmodule;
    }

    if (!cur_wmodule) {
        merror(MEM_ERROR, errno, strerror(errno));
        return (OS_INVALID);
    }

    // Get children
    if (children = OS_GetElementsbyNode(xml, node), !children) {
        mdebug1("Empty configuration for module '%s'", node->element);
    }

    //MS Graph module
    if (!strcmp(node->element, WM_MS_GRAPH_CONTEXT.name)) {
#ifdef CLIENT
        if (wm_ms_graph_read(xml, children, cur_wmodule) < 0) {
            OS_ClearNode(children);
            return OS_INVALID;
        }
#else
        if (agent_cfg) {
            if (wm_ms_graph_read(xml, children, cur_wmodule) < 0) {
                OS_ClearNode(children);
                return OS_INVALID;
            }
        } else {
            mwarn("The '%s' module only works for the agent", node->element);
        }
#endif
    }

    OS_ClearNode(children);
    return 0;
}
#endif

int Test_WModule(const char * path) {
    int fail = 0;
    int agent_cfg = 1;
    wmodule *test_wmodule;
    os_calloc(1, sizeof(wmodule), test_wmodule);

    if (ReadConfig(CAGENT_CONFIG | CWMODULE, path, &test_wmodule, &agent_cfg) < 0) {
        merror(RCONFIG_ERROR,"WModule", path);
        fail = 1;
    }

    wm_free(test_wmodule);

    if (fail) {
        return -1;
    } else {
        return 0;
    }
}
