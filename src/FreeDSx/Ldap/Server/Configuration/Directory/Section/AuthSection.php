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

use function count;
use function sprintf;
use function strcasecmp;
use function strtoupper;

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

    private const BOOLEAN_TRUE = 'TRUE';

    private const BOOLEAN_FALSE = 'FALSE';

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
                self::REQUIRED => [self::booleanValue($options->isRequireAuthentication())],
                self::ALLOW_ANONYMOUS => [self::booleanValue($options->isAllowAnonymous())],
                self::CONFIDENTIALITY => [self::confidentialityValue($options->getRequireConfidentiality())],
            ],
        );
    }

    public function applyTo(
        ServerOptions $options,
        Entry $entry,
    ): void {
        $options
            ->setRequireAuthentication(self::booleanIn(
                $entry,
                self::REQUIRED,
                ServerListenerOptionsInterface::DEFAULT_REQUIRE_AUTHENTICATION,
            ))
            ->setAllowAnonymous(self::booleanIn(
                $entry,
                self::ALLOW_ANONYMOUS,
                ServerListenerOptionsInterface::DEFAULT_ALLOW_ANONYMOUS,
            ))
            ->setRequireConfidentiality(self::confidentialityIn($entry));
    }

    /**
     * Also refuses a confidentiality requirement the listener could never satisfy, as it would refuse the manager too.
     */
    public function assertValid(Entry $entry): void
    {
        self::booleanIn(
            $entry,
            self::REQUIRED,
            ServerListenerOptionsInterface::DEFAULT_REQUIRE_AUTHENTICATION,
        );
        self::booleanIn(
            $entry,
            self::ALLOW_ANONYMOUS,
            ServerListenerOptionsInterface::DEFAULT_ALLOW_ANONYMOUS,
        );
        $confidentiality = self::confidentialityIn($entry);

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
    private static function booleanIn(
        Entry $entry,
        string $attribute,
        bool $default,
    ): bool {
        $accepted = self::BOOLEAN_TRUE . ' or ' . self::BOOLEAN_FALSE;
        $value = self::valueIn(
            $entry,
            $attribute,
            $accepted,
        );

        return match ($value === null ? null : strtoupper($value)) {
            null => $default,
            self::BOOLEAN_TRUE => true,
            self::BOOLEAN_FALSE => false,
            default => self::refuse(
                $attribute,
                $accepted,
            ),
        };
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function confidentialityIn(Entry $entry): ConfidentialityRequirement
    {
        $accepted = 'none, credentialBind or allOperations';
        $value = self::valueIn(
            $entry,
            self::CONFIDENTIALITY,
            $accepted,
        );

        if ($value === null) {
            return ServerListenerOptionsInterface::DEFAULT_REQUIRE_CONFIDENTIALITY;
        }

        foreach (ConfidentialityRequirement::cases() as $requirement) {
            if (strcasecmp($value, self::confidentialityValue($requirement)) === 0) {
                return $requirement;
            }
        }

        self::refuse(
            self::CONFIDENTIALITY,
            $accepted,
        );
    }

    /**
     * @throws InvalidArgumentException when the attribute holds more than one value
     */
    private static function valueIn(
        Entry $entry,
        string $attribute,
        string $accepted,
    ): ?string {
        $values = $entry->get($attribute)?->getValues() ?? [];

        if ($values === []) {
            return null;
        }
        if (count($values) === 1) {
            return $values[0];
        }

        self::refuse(
            $attribute,
            $accepted,
        );
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function refuse(
        string $attribute,
        string $accepted,
    ): never {
        throw new InvalidArgumentException(sprintf(
            'The attribute "%s" must hold one of %s.',
            $attribute,
            $accepted,
        ));
    }

    private static function booleanValue(bool $value): string
    {
        return $value
            ? self::BOOLEAN_TRUE
            : self::BOOLEAN_FALSE;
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
