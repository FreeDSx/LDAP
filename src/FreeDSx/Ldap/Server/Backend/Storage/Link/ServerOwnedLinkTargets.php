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

namespace FreeDSx\Ldap\Server\Backend\Storage\Link;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyEntry;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

use function array_map;
use function count;
use function preg_match;
use function str_contains;
use function strcasecmp;
use function strtolower;

/**
 * Tells whether a linked value names an entry within a server-owned naming context, however the value spells it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerOwnedLinkTargets
{
    /**
     * Printable ASCII without a backslash, which RFC 4518 preparation only folds in case.
     */
    private const PLAIN_NAME = '/^[\x20-\x5B\x5D-\x7E]*$/';

    /**
     * @var list<string> The value of each server-owned root's top RDN, as a canonical name spells it.
     */
    private array $rootValues;

    public function __construct(
        private NamingContextRegistry $registry,
        private LinkedAttributes $linked,
        private AttributeTypeSpelling $spelling,
    ) {
        $this->rootValues = array_map(
            static fn(Dn $suffix): string => self::topValueOf($suffix),
            $registry->serverInternalSuffixes(),
        );
    }

    /**
     * Whether the value names an entry there that nothing outside may link to.
     */
    public function isServerOwned(
        string $name,
        string $value,
    ): bool {
        // Only escapes, controls and non-ASCII letters can hide a root's value until the name is prepared.
        if (preg_match(self::PLAIN_NAME, $value) === 1 && !$this->holdsRootValue(strtolower($value))) {
            return false;
        }
        $target = $this->linked->targetOf(
            $name,
            $value,
        );

        if (!$this->holdsRootValue($target->lcDn)) {
            return false;
        }
        // A value that is no DN names no entry, and the write refuses it elsewhere.
        if (!Dn::isValid($target->name)) {
            return false;
        }

        $dn = $this->spelling->dn(new Dn($target->name));

        return $this->registry->isWithinServerInternal($dn)
            && !($this->isPolicyAssignment($name) && PolicyEntry::isShared($dn));
    }

    /**
     * Whether the value assigns a shared password policy, which is all that may link into a server-owned context.
     */
    public function isSharedPolicyAssignment(
        string $name,
        string $value,
    ): bool {
        return $this->isPolicyAssignment($name)
            && Dn::isValid($value)
            && PolicyEntry::isShared($this->spelling->dn(new Dn($value)));
    }

    /**
     * Only the untagged attribute assigns a policy, as an attribute option names a separate attribute.
     */
    private function isPolicyAssignment(string $name): bool
    {
        return strcasecmp(
            $this->linked->primaryName($name),
            PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
        ) === 0;
    }

    /**
     * Whether a lowercased name holds a server-owned root's top value, which any unescaped spelling within it does.
     */
    private function holdsRootValue(string $name): bool
    {
        foreach ($this->rootValues as $rootValue) {
            if (str_contains($name, $rootValue)) {
                return true;
            }
        }

        return false;
    }

    private static function topValueOf(Dn $suffix): string
    {
        $suffixRDNs = $suffix->normalize()->toArray();
        $top = $suffixRDNs[count($suffixRDNs) - 1];

        return strtolower($top->getValue());
    }
}
