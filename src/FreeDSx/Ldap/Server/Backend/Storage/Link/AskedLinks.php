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

use Generator;

use function array_keys;
use function array_values;

/**
 * Values asked about an entry's links, each resolved once to the link it names.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AskedLinks
{
    /**
     * @param array<array-key, string> $withoutUid Each value naming no uid, by the canonical DN of the entry it names.
     * @param array<array-key, array<array-key, string>> $withUid Each value carrying a uid, by canonical DN then uid.
     */
    private function __construct(
        private array $withoutUid,
        private array $withUid,
    ) {}

    /**
     * Collects each value under the link it names, keyed by DN and uid rather than a joined copy of the DN.
     *
     * @param list<array{LinkTarget, string}> $asked Each value's target and the value as it was asked for.
     */
    public static function of(array $asked): self
    {
        $withoutUid = [];
        $withUid = [];

        foreach ($asked as [$target, $value]) {
            if ($target->uid === '') {
                $withoutUid[$target->lcDn] = $value;
            } else {
                $withUid[$target->lcDn][$target->uid] = $value;
            }
        }

        return new self(
            $withoutUid,
            $withUid,
        );
    }

    public function isEmpty(): bool
    {
        return $this->withoutUid === [] && $this->withUid === [];
    }

    /**
     * The canonical DN of every entry the values name.
     *
     * @return list<string>
     */
    public function names(): array
    {
        $names = [];

        foreach ([$this->withoutUid, $this->withUid] as $byName) {
            // A numeric DN becomes an integer key and is read back as a string.
            foreach (array_keys($byName) as $name) {
                $names[$name] = (string) $name;
            }
        }

        return array_values($names);
    }

    /**
     * The value asked for the link to the entry with the uid, or null when none was.
     */
    public function valueOf(
        string $lcDn,
        string $uid,
    ): ?string {
        return $uid === ''
            ? $this->withoutUid[$lcDn] ?? null
            : $this->withUid[$lcDn][$uid] ?? null;
    }

    /**
     * Each asked link as its canonical DN, its uid and the value asked for it.
     *
     * @return Generator<int, array{string, string, string}>
     */
    public function links(): Generator
    {
        foreach ($this->withoutUid as $lcDn => $value) {
            yield [(string) $lcDn, '', $value];
        }
        foreach ($this->withUid as $lcDn => $byUid) {
            foreach ($byUid as $uid => $value) {
                yield [(string) $lcDn, (string) $uid, $value];
            }
        }
    }
}
