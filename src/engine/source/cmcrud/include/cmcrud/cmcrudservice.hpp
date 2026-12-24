// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _CMCRUD_CMCRUDSERVICE_HPP
#define _CMCRUD_CMCRUDSERVICE_HPP

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <base/json.hpp>
#include <base/name.hpp>

#include <builder/ivalidator.hpp>
#include <cmstore/icmstore.hpp>
#include <cmstore/types.hpp>
#include <kvdbstore/ikvdbmanager.hpp>

#include <cmcrud/icmcrudservice.hpp>

namespace cm::crud
{

class CrudService final : public ICrudService
{
public:
    CrudService(const std::shared_ptr<cm::store::ICMStore>& store,
                const std::shared_ptr<builder::IValidator>& validator,
                const std::shared_ptr<kvdbstore::IKVDBManager>& kvdbManager);

    ~CrudService() override = default;

    /******************************* Namespaces *******************************/
    std::vector<cm::store::NamespaceId> listNamespaces() const override;
    void createNamespace(const cm::store::NamespaceId& nsId) override;
    bool existsNamespace(const cm::store::NamespaceId& nsId) const override;
    void deleteNamespace(const cm::store::NamespaceId& nsId) override;
    cm::store::dataType::Policy importNamespace(const cm::store::NamespaceId& nsId,
                                                std::string_view jsonDocument,
                                                std::string_view originSpace,
                                                bool force) override;
    void importNamespace(const cm::store::NamespaceId& nsId,
                         const std::vector<json::Json>& kvdbs,
                         const std::vector<json::Json>& decoders,
                         const std::vector<json::Json>& filters,
                         const std::vector<json::Json>& integrations,
                         const json::Json& policy,
                         bool softValidation) override;

    /********************************* Policy *********************************/
    void upsertPolicy(const cm::store::NamespaceId& nsId, const json::Json& policy) override;
    void deletePolicy(const cm::store::NamespaceId& nsId) override;

    /***************************** Generic resources **************************/
    std::vector<ResourceSummary> listResources(const cm::store::NamespaceId& nsId,
                                               cm::store::ResourceType type) const override;
    json::Json getResourceByUUID(const cm::store::NamespaceId& nsId, const std::string& uuid) const override;
    void upsertResource(const cm::store::NamespaceId& nsId,
                        cm::store::ResourceType type,
                        const json::Json& resource) override;
    void deleteResourceByUUID(const cm::store::NamespaceId& nsId, const std::string& uuid) override;

    // Public validate
    void validateResource(cm::store::ResourceType type, const json::Json& payload) override;

private:
    std::weak_ptr<cm::store::ICMStore> m_store;
    std::weak_ptr<builder::IValidator> m_validator;
    std::weak_ptr<kvdbstore::IKVDBManager> m_kvdbManager;

    // Helper methods to safely access weak_ptr resources
    std::shared_ptr<cm::store::ICMStore> getStore() const;
    std::shared_ptr<builder::IValidator> getValidator() const;

    void validatePolicy(const std::shared_ptr<cm::store::ICMStoreNSReader>& nsReader,
                        const cm::store::dataType::Policy& policy) const;
    void validateIntegration(const std::shared_ptr<cm::store::ICMStoreNSReader>& nsReader,
                             const cm::store::dataType::Integration& integration) const;
    void validateAsset(const std::shared_ptr<cm::store::ICMStoreNSReader>& nsReader, const json::Json& asset) const;

    // Namespace helpers
    std::shared_ptr<cm::store::ICMStoreNSReader> getNamespaceStoreView(const cm::store::NamespaceId& nsId) const;
    std::shared_ptr<cm::store::ICMstoreNS> getNamespaceStore(const cm::store::NamespaceId& nsId) const;

    // Loaded KVDB copies (kvdbstore) are dropped after every store call that can change or remove a KVDB, so the next
    // build reads the store again: the KVDB the store says it changed, or the whole namespace when the call throws.
    // A manager that is gone has no copies left, so the two last ones do nothing then.

    /// Runs a call that changes the store. If it throws, drops every loaded KVDB of the namespace and rethrows.
    template<typename Change>
    auto changeStore(const cm::store::NamespaceId& nsId, Change&& change) const;

    /// Updates a resource by UUID and, if the store reports that it was a KVDB, drops its loaded copy.
    void updateByUUID(const cm::store::NamespaceId& nsId,
                      cm::store::ICMstoreNS& ns,
                      const std::string& uuid,
                      const std::string& name,
                      const json::Json& content) const;

    void forgetLoadedKvdb(const cm::store::NamespaceId& nsId, const std::string& name) const noexcept;
    void forgetLoadedKvdbs(const cm::store::NamespaceId& nsId) const noexcept;
};

} // namespace cm::crud

#endif // _CMCRUD_CMCRUDSERVICE_HPP
