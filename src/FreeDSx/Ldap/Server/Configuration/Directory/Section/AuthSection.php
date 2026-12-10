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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Section;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryUuid;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;

use function array_keys;
use function sprintf;

/**
 * Who may bind and over what connection, held in cn=auth,cn=config; an absent setting takes its default.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AuthSection implements ConfigSectionInterface
{
    public const DN = 'cn=auth,' . NamingContextRegistry::CONFIG_SUFFIX;

    private const OBJECT_CLASS = 'freeDSxAuth';

    private const REQUIRED = 'freeDSxAuthRequired';

    private const ALLOW_ANONYMOUS = 'freeDSxAuthAllowAnonymous';

    private const CONFIDENTIALITY = 'freeDSxAuthConfidentiality';

    /**
     * Held once, since every modify the server handles is compared against it.
     */
    private Dn $dn;

    /**
     * @param ListenerProtection $protection Whether the listener can satisfy a confidentiality requirement.
     */
    public function __construct(private ListenerProtection $protection)
    {
        $this->dn = new Dn(self::DN);
    }

    public function dn(): Dn
    {
        return $this->dn;
    }

    public function settings(): array
    {
        return [
            self::REQUIRED,
            self::ALLOW_ANONYMOUS,
            self::CONFIDENTIALITY,
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        return Entry::fromArray(
            self::DN,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => ['auth'],
                AttributeTypeOid::NAME_ENTRY_UUID => [ConfigEntryUuid::Auth->value],
                self::REQUIRED => [SettingValues::fromBoolean($options->isRequireAuthentication())],
                self::ALLOW_ANONYMOUS => [SettingValues::fromBoolean($options->isAllowAnonymous())],
                self::CONFIDENTIALITY => [self::confidentialityValue($options->getRequireConfidentiality())],
            ],
        );
    }

    public function applyTo(
        ServerOptions $options,
        Entry $entry,
    ): void {
        $values = new SettingValues($entry);

        $options
            ->setRequireAuthentication(
                $values->boolean(self::REQUIRED) ?? ServerListenerOptionsInterface::DEFAULT_REQUIRE_AUTHENTICATION,
            )
            ->setAllowAnonymous(
                $values->boolean(self::ALLOW_ANONYMOUS) ?? ServerListenerOptionsInterface::DEFAULT_ALLOW_ANONYMOUS,
            )
            ->setRequireConfidentiality(self::confidentialityIn($values));
    }

    /**
     * Also refuses a confidentiality requirement the listener could never satisfy, as it would refuse the manager too.
     */
    public function assertValid(Entry $entry): void
    {
        $values = new SettingValues($entry);
        $values->boolean(self::REQUIRED);
        $values->boolean(self::ALLOW_ANONYMOUS);
        $confidentiality = self::confidentialityIn($values);

        if ($confidentiality === ConfidentialityRequirement::None || $this->protection->canProtectConnections()) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The attribute "%s" needs a listener that can protect a connection; configure TLS or a unix socket first.',
            self::CONFIDENTIALITY,
        ));
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function confidentialityIn(SettingValues $values): ConfidentialityRequirement
    {
        $requirements = [];
        foreach (ConfidentialityRequirement::cases() as $requirement) {
            $requirements[self::confidentialityValue($requirement)] = $requirement;
        }

        $word = $values->word(
            self::CONFIDENTIALITY,
            array_keys($requirements),
        );

        return $word === null
            ? ServerListenerOptionsInterface::DEFAULT_REQUIRE_CONFIDENTIALITY
            : $requirements[$word];
    }

    private static function confidentialityValue(ConfidentialityRequirement $requirement): string
    {
        return match ($requirement) {
            ConfidentialityRequirement::None => 'none',
            ConfidentialityRequirement::CredentialBind => 'credentialBind',
            ConfidentialityRequirement::AllOperations => 'allOperations',
        };
    }
}
