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

namespace FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;

use function array_map;
use function array_unique;
use function count;
use function hash;
use function implode;
use function in_array;
use function sort;
use function strcasecmp;

/**
 * The credential policy a read-only node's entry carries, read as the node stored it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CredentialPolicy
{
    private const DENY = [
        NodeEntry::ATTRIBUTE_DENY_GROUP,
        NodeEntry::ATTRIBUTE_DENY_SUBTREE,
    ];

    /**
     * Whether any allow value is present, including one that does not parse.
     */
    public bool $hasAllow;

    /**
     * @param list<Dn> $allowGroups
     * @param list<Dn> $allowSubtrees
     * @param list<Dn> $denyGroups
     * @param list<Dn> $denySubtrees
     * @param bool $hasAllow Whether an allow value that does not parse is present.
     * @param list<string> $unusable The policy attributes whose form makes the policy refuse everyone.
     */
    public function __construct(
        public array $allowGroups = [],
        public array $allowSubtrees = [],
        public array $denyGroups = [],
        public array $denySubtrees = [],
        bool $hasAllow = false,
        public array $unusable = [],
    ) {
        $this->hasAllow = $hasAllow
            || $allowGroups !== []
            || $allowSubtrees !== [];
    }

    /**
     * Identifies what the policy decides, the same for any order or spelling of its values.
     */
    public function digest(): string
    {
        $unusable = $this->unusable;
        sort($unusable);

        return hash(
            'sha256',
            implode(
                "\0",
                [
                    self::digestOf($this->allowGroups),
                    self::digestOf($this->allowSubtrees),
                    self::digestOf($this->denyGroups),
                    self::digestOf($this->denySubtrees),
                    $this->hasAllow ? '1' : '0',
                    implode(
                        ',',
                        $unusable,
                    ),
                ],
            ),
        );
    }

    /**
     * A spelling or value a write would refuse is read fail-closed, as stored entries skip the checks a write makes.
     */
    public static function fromEntry(
        Entry $node,
        Schema $schema,
        AttributeTypeSpelling $spelling,
    ): self {
        $values = [
            NodeEntry::ATTRIBUTE_ALLOW_GROUP => [],
            NodeEntry::ATTRIBUTE_ALLOW_SUBTREE => [],
            NodeEntry::ATTRIBUTE_DENY_GROUP => [],
            NodeEntry::ATTRIBUTE_DENY_SUBTREE => [],
        ];
        $hasAllow = false;
        $unusable = [];

        foreach ($node->getAttributes() as $attribute) {
            $name = self::policyAttribute(
                $attribute,
                $schema,
            );

            if ($name === null || $attribute->count() === 0) {
                continue;
            }

            $isDeny = in_array(
                $name,
                self::DENY,
                true,
            );
            $isExact = self::isExactly(
                $attribute,
                $name,
                $schema,
            );
            $parsedDNs = self::parseValuesAsDNs(
                $attribute,
                $spelling,
            );
            $hasAllow = $hasAllow || !$isDeny;
            $isMalformedDeny = $isDeny && count($parsedDNs) !== $attribute->count();

            if (!$isExact || $isMalformedDeny) {
                $unusable[] = $name;

                continue;
            }

            $values[$name] = [...$values[$name], ...$parsedDNs];
        }

        return new self(
            $values[NodeEntry::ATTRIBUTE_ALLOW_GROUP],
            $values[NodeEntry::ATTRIBUTE_ALLOW_SUBTREE],
            $values[NodeEntry::ATTRIBUTE_DENY_GROUP],
            $values[NodeEntry::ATTRIBUTE_DENY_SUBTREE],
            $hasAllow,
            $unusable,
        );
    }

    /**
     * The policy attribute an attribute is, by any spelling, or descends from; by name alone when the schema lacks it.
     */
    private static function policyAttribute(
        Attribute $attribute,
        Schema $schema,
    ): ?string {
        foreach (NodeEntry::CREDENTIAL_POLICY as $name) {
            $isNamed = strcasecmp(
                $attribute->getName(),
                $name,
            ) === 0;
            $isTyped = $schema->isTypeOrSubtypeOf(
                $attribute->getName(),
                $name,
            );

            if ($isNamed || $isTyped) {
                return $name;
            }
        }

        return null;
    }

    /**
     * The values that parse as DNs, spelled by primary names.
     *
     * @return list<Dn>
     */
    private static function parseValuesAsDNs(
        Attribute $attribute,
        AttributeTypeSpelling $spelling,
    ): array {
        $parsedDNs = [];

        foreach ($attribute->getValues() as $value) {
            if (Dn::isValid($value)) {
                $parsedDNs[] = $spelling->dn(new Dn($value));
            }
        }

        return $parsedDNs;
    }

    /**
     * @param list<Dn> $names
     */
    private static function digestOf(array $names): string
    {
        $normalized = array_map(
            static fn(Dn $dn): string => $dn->normalizedString(),
            $names,
        );
        sort($normalized);

        return implode(
            "\n",
            array_unique($normalized),
        );
    }

    private static function isExactly(
        Attribute $attribute,
        string $name,
        Schema $schema,
    ): bool {
        $canonical = $schema->canonicalAttributeName($attribute->getName());
        $sameType = strcasecmp(
            $canonical,
            $name,
        ) === 0;

        return $sameType && !$attribute->hasOptions();
    }
}
