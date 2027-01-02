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

namespace FreeDSx\Ldap\Server\Backend\Storage\Journal\Change;

use DateTimeImmutable;
use DateTimeInterface;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;

/**
 * A PendingChange stamped by the journal.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ChangeRecord
{
    public function __construct(
        public int $seq,
        public ReplicaId $origin,
        public DateTimeImmutable $createdAt,
        public PendingChange $change,
        public string $token,
    ) {}

    public function withPreImage(Entry $preImage): self
    {
        return new self(
            $this->seq,
            $this->origin,
            $this->createdAt,
            $this->change->withPreImage($preImage),
            $this->token,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'seq' => $this->seq,
            'origin' => (string) $this->origin,
            'created_at' => $this->createdAt->format(DateTimeInterface::ATOM),
            ...$this->change->toArray(),
        ];
    }
}
