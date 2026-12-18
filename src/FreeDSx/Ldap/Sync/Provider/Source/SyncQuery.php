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

namespace FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeScope;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudience;

/**
 * What one consumer syncs, who it syncs as, the message its responses answer, and the content its cookies name.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncQuery
{
    public function __construct(
        public ChangeScope $scope,
        public SyncBase $base,
        public SearchRequest $request,
        public SyncAudience $audience,
        public int $messageId,
        public string $contentKey,
    ) {}
}
