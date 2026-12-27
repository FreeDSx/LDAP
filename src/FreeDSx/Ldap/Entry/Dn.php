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

namespace FreeDSx\Ldap\Entry;

use ArrayIterator;
use Countable;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\InvalidDnSyntaxException;
use FreeDSx\Ldap\Exception\UnexpectedValueException;
use FreeDSx\Ldap\Schema\Text;
use IteratorAggregate;
use Stringable;
use Traversable;

use function array_slice;
use function count;
use function implode;
use function str_ends_with;
use function strlen;
use function strpos;
use function strtolower;
use function substr;

/**
 * Represents a Distinguished Name.
 *
 * @implements IteratorAggregate<Rdn>
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class Dn implements IteratorAggregate, Countable, Stringable
{
    use UnescapedSeparatorTrait;

    /**
     * Maximum target DN length in bytes accepted by server request processing.
     */
    public const MAX_LENGTH = 8192;

    /**
     * @var ?Rdn[]
     */
    private ?array $pieces = null;

    private ?Dn $normalized = null;

    /**
     * Marks this DN as its own normalized copy without a reference cycle for the garbage collector.
     */
    private bool $isNormal = false;

    private bool $canonical = false;

    public function __construct(private readonly string $dn) {}

    public function __toString(): string
    {
        return $this->dn;
    }

    /**
     * Wrap an already-canonical DN string, skipping re-normalization.
     */
    public static function fromCanonical(string $canonical): self
    {
        $dn = new self($canonical);
        $dn->isNormal = true;
        $dn->canonical = true;

        return $dn;
    }

    /**
     * Wrap a DN read back from storage together with the canonical form stored beside it, skipping re-normalization.
     *
     * Note: This is a storage performance optimization and should not be used to construct DNs normally.
     *
     * @internal
     */
    public static function fromStored(
        string $dn,
        string $canonical,
    ): self {
        $stored = new self($dn);

        if ($canonical === $dn) {
            $stored->isNormal = true;
            $stored->canonical = true;

            return $stored;
        }

        $stored->normalized = self::fromCanonical($canonical);

        return $stored;
    }

    /**
     * Where an RDN sits under $parent, or at the root when there is none.
     */
    public static function fromRdn(
        Rdn $rdn,
        ?Dn $parent = null,
    ): self {
        // RFC 4511 4.9 lets a rename name the root DSE as the new superior.
        return $parent === null || $parent->isRootDse()
            ? new self($rdn->toString())
            : new self($rdn->toString() . ',' . $parent->toString());
    }

    /**
     * @throws UnexpectedValueException
     */
    public function getRdn(): Rdn
    {
        if ($this->pieces === null) {
            $this->parse();
        }
        if (!isset($this->pieces[0])) {
            throw new UnexpectedValueException('The DN has no RDN.');
        }

        return $this->pieces[0];
    }

    /**
     * @throws UnexpectedValueException
     */
    public function getParent(): ?Dn
    {
        if ($this->pieces === null && $this->canonical) {
            $parent = self::canonicalParent($this->dn);

            return $parent === ''
                ? null
                : self::fromCanonical($parent);
        }

        if ($this->pieces === null) {
            $this->parse();
        }

        $pieces = (array) $this->pieces;

        if (count($pieces) < 2) {
            return null;
        }

        $parentPieces = array_slice(
            $pieces,
            1,
        );
        $parent = new self(implode(
            ',',
            $parentPieces,
        ));
        $parent->pieces = $parentPieces;

        $normalized = $this->isNormal
            ? $this
            : $this->normalized;
        if ($normalized === null || !$normalized->canonical) {
            return $parent;
        }

        $parentCanonical = self::canonicalParent($normalized->toString());

        if ($parentCanonical === $parent->dn) {
            $parent->canonical = true;
            $parent->isNormal = true;

            return $parent;
        }

        $parent->normalized = self::fromCanonical($parentCanonical);

        return $parent;
    }

    /**
     * @inheritDoc
     * @return Traversable<Rdn>
     * @throws UnexpectedValueException
     */
    public function getIterator(): Traversable
    {
        return new ArrayIterator($this->toArray());
    }

    public function toString(): string
    {
        return $this->dn;
    }

    /**
     * RFC 4512 5.1: the zero-length DN names the root DSE.
     */
    public function isRootDse(): bool
    {
        return $this->dn === '';
    }

    /**
     * @inheritDoc
     * @psalm-return 0|positive-int
     * @throws UnexpectedValueException
     */
    public function count(): int
    {
        if ($this->pieces === null) {
            $this->parse();
        }

        return count((array) $this->pieces);
    }

    /**
     * @return Rdn[]
     * @throws InvalidDnSyntaxException
     * @throws UnexpectedValueException
     */
    public function toArray(): array
    {
        if ($this->pieces !== null) {
            return $this->pieces;
        }
        $this->parse();

        return ($this->pieces === null) ? [] : $this->pieces;
    }

    public static function isValid(Stringable|string $dn): bool
    {
        try {
            (new self((string) $dn))->toArray();

            return true;
        } catch (UnexpectedValueException|InvalidArgumentException) {
            return false;
        }
    }

    /**
     * The canonical (RFC 4518 caseIgnore) form of a DN string.
     */
    public static function normalized(string $dn): string
    {
        return DnNormalizer::canonicalize($dn);
    }

    /**
     * Return the canonical (RFC 4518 caseIgnore) copy of this DN.
     */
    public function normalize(): Dn
    {
        if ($this->isNormal) {
            return $this;
        }
        if ($this->normalized !== null) {
            return $this->normalized;
        }

        $canonical = DnNormalizer::tryCanonicalize($this->dn);

        if ($canonical === $this->dn) {
            $this->isNormal = true;
            $this->canonical = true;

            return $this;
        }

        if ($canonical !== null) {
            return $this->normalized = self::fromCanonical($canonical);
        }

        $fallback = strtolower($this->dn);

        if ($fallback === $this->dn) {
            $this->isNormal = true;

            return $this;
        }

        $unvalidated = new self($fallback);
        $unvalidated->isNormal = true;

        return $this->normalized = $unvalidated;
    }

    /**
     * The canonical (RFC 4518 caseIgnore) form of this DN as a string.
     */
    public function normalizedString(): string
    {
        return $this->normalize()->toString();
    }

    /**
     * Whether the DN is UTF-8 both as given and once its hexpairs are unescaped.
     */
    public function isUtf8(): bool
    {
        return Text::isUtf8($this->dn)
            && Text::isUtf8($this->normalizedString());
    }

    /**
     * Return true if this DN and $other name the same entry.
     *
     * @throws UnexpectedValueException
     */
    public function equals(Dn $other): bool
    {
        return $this->normalizedString() === $other->normalizedString();
    }

    /**
     * Return true if this DN is a direct child of $parent.
     *
     * @throws UnexpectedValueException
     */
    public function isChildOf(Dn $parent): bool
    {
        $thisDn = $this->normalizedString();

        if ($thisDn === '') {
            return false;
        }

        return self::canonicalParent($thisDn) === $parent->normalizedString();
    }

    /**
     * Return true if this DN is the same as, or a descendant of, $base.
     *
     * @throws UnexpectedValueException
     */
    public function isDescendantOf(Dn $base): bool
    {
        $baseDn = $base->normalizedString();
        $thisDn = $this->normalizedString();

        if ($baseDn === '') {
            return $thisDn !== '';
        }
        if ($thisDn === $baseDn) {
            return true;
        }
        $ancestorSuffix = ',' . $baseDn;

        return str_ends_with($thisDn, $ancestorSuffix)
            && self::isUnescapedAt($thisDn, strlen($thisDn) - strlen($ancestorSuffix));
    }

    /**
     * Parent of an already-canonical DN: the substring after the first unescaped RDN separator, empty for a single RDN.
     */
    public static function canonicalParent(string $canonical): string
    {
        $offset = 0;
        while (($pos = strpos($canonical, ',', $offset)) !== false) {
            if (self::isUnescapedAt($canonical, $pos)) {
                return substr($canonical, $pos + 1);
            }
            $offset = $pos + 1;
        }

        return '';
    }

    /**
     * @throws UnexpectedValueException
     */
    private function parse(): void
    {
        if ($this->dn === '') {
            $this->pieces = [];

            return;
        }
        $pieces = self::splitOnUnescaped($this->dn, ',');

        if (count($pieces) === 0) {
            throw new InvalidDnSyntaxException(sprintf(
                'The DN value "%s" is not valid.',
                $this->dn,
            ));
        }

        $parsedRDNs = [];
        foreach ($pieces as $i => $piece) {
            $parsedRDNs[$i] = Rdn::create($piece);
        }

        $this->pieces = $parsedRDNs;
    }
}
