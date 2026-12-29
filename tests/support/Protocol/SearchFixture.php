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

namespace Tests\Support\FreeDSx\Ldap\Protocol;

use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;

use function str_repeat;

/**
 * Searches of the seeded directory that more than one suite sends.
 */
final class SearchFixture
{
    public static function everyEntry(int $messageId): LdapMessageRequest
    {
        return new LdapMessageRequest(
            $messageId,
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
    }

    /**
     * A base search a little over the 256 KiB a session without a bind may send, matching nothing.
     */
    public static function pastTheAnonymousSize(): SearchRequest
    {
        return Operations::search(Filters::equal(
            'jpegPhoto',
            str_repeat(
                'x',
                300_000,
            ),
        ))
            ->base('dc=foo,dc=bar')
            ->useBaseScope();
    }
}
