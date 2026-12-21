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

namespace Tests\Support\FreeDSx\Ldap\Sync;

use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AttributeProjection;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeScope;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialWithholdingInterface;
use FreeDSx\Ldap\Sync\Provider\Access\NoCredentialWithholding;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudience;
use FreeDSx\Ldap\Sync\Provider\Source\SyncBase;
use FreeDSx\Ldap\Sync\Provider\Source\SyncQuery;

/**
 * Builds the query of a sync whose identity is sent a faithful copy.
 */
final class SyncQueryFixture
{
    public const CONTENT_KEY = 'content';

    public static function faithful(
        ChangeScope $scope,
        SyncBase $base,
        SearchRequest $request,
        TokenInterface $token,
        int $messageId,
        string $contentKey = self::CONTENT_KEY,
        Cancellation $cancellation = new Cancellation(),
        CredentialWithholdingInterface $credentials = new NoCredentialWithholding(),
        bool $isProxied = false,
    ): SyncQuery {
        return new SyncQuery(
            $scope,
            $base,
            $request,
            self::faithfulAudience(
                $request,
                $token,
                $credentials,
            ),
            $messageId,
            $contentKey,
            $cancellation,
            $isProxied,
        );
    }

    public static function faithfulAudience(
        SearchRequest $request,
        TokenInterface $token,
        CredentialWithholdingInterface $credentials = new NoCredentialWithholding(),
    ): SyncAudience {
        return SyncAudience::node(
            $token,
            AttributeProjection::forRequest(
                $request->getAttributes(),
                $request->getAttributesOnly(),
                SchemaResource::Core->load(),
            ),
            $credentials,
        );
    }
}
