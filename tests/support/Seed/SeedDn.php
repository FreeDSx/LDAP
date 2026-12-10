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

namespace Tests\Support\FreeDSx\Ldap\Seed;

/**
 * Where generated seed entries live and the mail domain they use, defaulting to what the load-test workloads address.
 */
final readonly class SeedDn
{
    public const PEOPLE = 'ou=people,dc=foo,dc=bar';

    public const GROUPS = 'ou=groups,dc=foo,dc=bar';

    public const MAIL_DOMAIN = 'foo.bar';

    public function __construct(
        public string $people = self::PEOPLE,
        public string $groups = self::GROUPS,
        public string $mailDomain = self::MAIL_DOMAIN,
    ) {}

    /**
     * A layout mailing under the base DN's dc components, falling back to example.com when it names none.
     */
    public static function fromBaseDn(
        string $baseDn,
        string $people,
        string $groups,
    ): self {
        return new self(
            people: $people,
            groups: $groups,
            mailDomain: self::mailDomainOf($baseDn),
        );
    }

    public function personCn(int $index): string
    {
        return 'seed-' . $index;
    }

    public function person(int $index): string
    {
        return 'cn=' . $this->personCn($index) . ',' . $this->people;
    }

    public function mail(string $localPart): string
    {
        return $localPart . '@' . $this->mailDomain;
    }

    public function group(string $cn): string
    {
        return 'cn=' . $cn . ',' . $this->groups;
    }

    private static function mailDomainOf(string $baseDn): string
    {
        if (preg_match_all('/dc=([^,]+)/i', $baseDn, $matches) === 0) {
            return 'example.com';
        }

        return implode(
            '.',
            array_map(
                'strtolower',
                $matches[1],
            ),
        );
    }
}
