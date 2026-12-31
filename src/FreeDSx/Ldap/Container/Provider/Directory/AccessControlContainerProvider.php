<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Container\Provider\Directory;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\Provider\ContainerProviderInterface;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessControlReloader;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicyFactory;
use FreeDSx\Ldap\Server\AccessControl\Policy\AclRuleNames;
use FreeDSx\Ldap\Server\AccessControl\Policy\ConfidentialAttributeAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\PrivilegedBypassAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReservedContextAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\Stored\StoredAccessPolicy;
use FreeDSx\Ldap\Server\AccessControl\Subject\InstalledAdministratorsSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldAttributePolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverChain;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\DnBindNameResolver;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Write\WriterStanding;
use FreeDSx\Ldap\Server\Configuration\Directory\FollowedDirectoryConfiguration;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredAccessSettings;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerOptions;

/**
 * Registers what decides who a client is and what it may do in the directory.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class AccessControlContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            AclRuleNames::class => static fn(Container $c): AclRuleNames => new AclRuleNames(
                $c->get(Schema::class),
                $c->get(AttributeTypeSpelling::class),
            ),
            AccessPolicyFactory::class => static fn(): AccessPolicyFactory => new AccessPolicyFactory(),
            ReloadableAccessControl::class => $this->makeReloadableAccessControl(...),
            FollowedConfigurationInterface::class => static fn(Container $c): FollowedConfigurationInterface
                => new FollowedDirectoryConfiguration(
                    new AccessControlReloader(
                        $c->get(ReloadableAccessControl::class),
                        $c->get(AccessPolicyFactory::class),
                        $c->get(StoredAccessSettings::class),
                        $c->get(Schema::class),
                        $c->get(ServedSettings::class),
                    ),
                    $c->get(SchemaFingerprintStoreInterface::class),
                ),
            AccessControlInterface::class => $this->makeAccessControl(...),
            ProxyGrant::class => static fn(Container $c): ProxyGrant => new ProxyGrant(
                $c->get(AccessControlInterface::class),
                new ManagerElevation(),
            ),
            WriterStanding::class => $this->makeWriterStanding(...),
            BindNameResolverInterface::class => $this->makeIdentityResolverChain(...),
            CredentialPolicyEvaluator::class => $this->makeCredentialPolicyEvaluator(...),
            NodeCredentialPolicies::class => $this->makeNodeCredentialPolicies(...),
        ];
    }

    private function makeReloadableAccessControl(Container $container): ReloadableAccessControl
    {
        $schema = $container->get(Schema::class);
        $access = $container->get(ServedSettings::class)->access;
        $policies = $container->get(AccessPolicyFactory::class);

        return new ReloadableAccessControl(
            $policies->make(
                $schema,
                $access,
            ),
            $access,
            new StoredAccessPolicy(
                $schema,
                $container->get(StoredAccessSettings::class),
                $policies,
            ),
        );
    }

    /**
     * The access policy, wrapped so a privileged token bypasses it and confidential attributes are withheld.
     */
    private function makeAccessControl(Container $container): AccessControlInterface
    {
        $configured = $container->get(ReloadableAccessControl::class);

        $acl = new PrivilegedBypassAccessControl(new ReservedContextAccessControl(
            new ConfidentialAttributeAccessControl(
                $configured,
                new WithheldAttributePolicy(
                    $configured,
                    $container->get(Schema::class),
                ),
            ),
            $container->get(NamingContextRegistry::class),
        ));

        // Both wrappers pass this inward to the access policy.
        $acl->setBackend($container->get(ReadBackendInterface::class));

        return $acl;
    }

    private function makeWriterStanding(Container $container): WriterStanding
    {
        $accessControl = $container->get(ReloadableAccessControl::class);

        // A group of administrators reads its members through the same backend access control does.
        $accessControl->setBackend($container->get(ReadBackendInterface::class));

        return new WriterStanding(new InstalledAdministratorsSubjectMatcher($accessControl));
    }

    /**
     * The configured resolver behind a DN resolver, which wins whenever the bind name already is a DN.
     */
    private function makeIdentityResolverChain(Container $container): BindNameResolverInterface
    {
        $spelling = $container->get(AttributeTypeSpelling::class);
        $configured = $container->get(ServerOptions::class)->getIdentityResolver();

        return new BindNameResolverChain([
            new DnBindNameResolver($spelling),
            $configured instanceof AttributeSearchBindNameResolver
                ? $configured->spelledBy($spelling)
                : $configured,
        ]);
    }

    /**
     * The access control is resolved first, which hands its group administrators the backend they read members from.
     */
    private function makeCredentialPolicyEvaluator(Container $container): CredentialPolicyEvaluator
    {
        $container->get(AccessControlInterface::class);

        return new CredentialPolicyEvaluator(
            $container->get(ReadBackendInterface::class),
            $container->get(ReloadableAccessControl::class),
            $container->get(AttributeTypeSpelling::class),
            $container->get(ReferenceIntegrityInterface::class),
            $container->get(LinkedAttributes::class),
        );
    }

    private function makeNodeCredentialPolicies(Container $container): NodeCredentialPolicies
    {
        return new NodeCredentialPolicies(
            $container->get(ReadEntryInterface::class),
            $container->get(Schema::class),
            $container->get(AttributeTypeSpelling::class),
        );
    }
}
