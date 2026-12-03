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

namespace FreeDSx\Ldap\Search;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Control\Vlv\VlvResponseControl;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResponse;

use function max;
use function min;

/**
 * Provides a simple wrapper around a VLV (Virtual List View) search operation.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class Vlv
{
    private ?VlvResponseControl $control = null;

    private int $offset = 1;

    private ?string $value = null;

    private SortingControl $sort;

    private bool $asPercentage = false;

    public function __construct(
        private LdapClient $client,
        private SearchRequest $search,
        SortingControl|SortKey|string $sort,
        private int $after = 100,
        private int $before = 0,
    ) {
        $this->sort = $sort instanceof SortingControl
            ? $sort
            : Controls::sort($sort);
    }

    /**
     * Target the first entry whose primary sort key is at or past the value, in place of an offset.
     */
    public function startAtValue(?string $value): self
    {
        $this->value = $value;

        return $this;
    }

    /**
     * As a percentage the moveTo, moveForward, moveBackward, and position methods work with numbers 0 - 100 and should
     * be interpreted as percentages.
     */
    public function asPercentage(bool $asPercentage = true): self
    {
        $this->asPercentage = $asPercentage;

        return $this;
    }

    /**
     * Request to start at a specific offset/percentage of entries.
     */
    public function startAt(int $offset): self
    {
        $this->value = null;
        $this->offset = $this->bounded($offset);

        return $this;
    }

    /**
     * Move backward the specified number or percentage from the current position.
     */
    public function moveBackward(int $size): self
    {
        $this->leaveTypedown();
        $this->offset = $this->bounded($this->offset - $size);

        return $this;
    }

    /**
     * Move forward the specified number or percentage from the current position.
     */
    public function moveForward(int $size): self
    {
        $this->leaveTypedown();
        $this->offset = $this->bounded($this->offset + $size);

        return $this;
    }

    /**
     * Moves the starting entry of the list to a specific position/percentage of the total list. An alias for startAt().
     */
    public function moveTo(int $position): self
    {
        return $this->startAt($position);
    }

    /**
     * Retrieve the following number of entries after the position specified.
     */
    public function afterPosition(int $after): self
    {
        $this->after = $after;

        return $this;
    }

    /**
     * Retrieve the following number of entries before the position specified.
     */
    public function beforePosition(int $before): self
    {
        $this->before = $before;

        return $this;
    }

    /**
     * Get the server's entry offset of the current list.
     */
    public function listOffset(): ?int
    {
        return ($this->control !== null) ? $this->control->getOffset() : null;
    }

    /**
     * Get the severs estimate, from the last request, that indicates how many entries are in the list.
     */
    public function listSize(): ?int
    {
        return ($this->control !== null) ? $this->control->getCount() : null;
    }

    /**
     * Get the current position in the list. When as percentage was specified this will be expressed as a percentage.
     * Use listOffset for a specific entry offset position.
     */
    public function position(): ?int
    {
        $control = $this->control;
        $pos = $control?->getOffset();
        if ($control === null || $pos === null) {
            return null;
        }

        if (!$this->asPercentage) {
            return $pos;
        }
        $count = $this->listCount();

        if ($count === 0) {
            return 0;
        }

        # A target past the end of the list is reported as the count plus one, which still reads as 100%.
        return min(
            100,
            max(
                0,
                (int) round($pos * 100 / $count),
            ),
        );
    }

    /**
     * Whether we are at the end of the list.
     */
    public function isAtEndOfList(): bool
    {
        if ($this->control === null) {
            return false;
        }

        $control = $this->control;

        if ((((int) $control->getOffset() + $this->after) >= $this->listCount())) {
            return true;
        }

        return $control->getOffset() === $control->getCount();
    }

    /**
     * Whether we are currently at the start of the list.
     */
    public function isAtStartOfList(): bool
    {
        if ($this->control === null) {
            return false;
        }
        $control = $this->control;
        if ($this->before !== 0 && ((int) $control->getOffset() - $this->before) <= 1) {
            return true;
        }

        return $control->getOffset() === 1;
    }

    /**
     * @return Entries<Entry>
     *
     * @throws ProtocolException
     * @throws OperationException
     */
    public function getEntries(): Entries
    {
        return $this->send();
    }

    /**
     * @return Entries<Entry>
     *
     * @throws OperationException
     * @throws ProtocolException
     */
    private function send(): Entries
    {
        $contextId = ($this->control !== null) ? $this->control->getContextId() : null;
        $message = $this->client->sendAndReceive($this->search, $this->createVlvControl($contextId), $this->sort);
        $control = $message->controls()->get(Control::OID_VLV_RESPONSE);
        if (!$control instanceof VlvResponseControl) {
            throw new ProtocolException('Expected a VLV response control, but received none.');
        }
        $this->control = $control;
        /** @var SearchResponse $response */
        $response = $message->getResponse();

        return $response->getEntries();
    }

    private function createVlvControl(?string $contextId): VlvControl
    {
        if ($this->value !== null) {
            return Controls::vlvAssertion(
                before: $this->before,
                after: $this->after,
                value: $this->value,
                contextId: $contextId,
            );
        }
        $count = $this->assumedCount();
        $offset = $this->targetOffset($count);

        # Offset 1 with a count of 1 names the last entry (draft §5), while a count of 0 keeps it the first.
        return Controls::vlv(
            before: $this->before,
            after: $this->after,
            offset: $offset,
            count: ($offset === 1 && $count === 1) ? 0 : $count,
            contextId: $contextId,
        );
    }

    /**
     * The content count to send, assuming 100 for a percentage until the server reports one.
     */
    private function assumedCount(): int
    {
        if ($this->control === null && $this->asPercentage) {
            return 100;
        }

        return $this->listCount();
    }

    /**
     * The offset to send, scaling a percentage to the count and never pointing before the first entry.
     */
    private function targetOffset(int $count): int
    {
        $offset = $this->bounded($this->offset);

        if ($this->asPercentage) {
            $offset = (int) round(($count / 100) * $offset);
        }

        return max(
            1,
            $offset,
        );
    }

    /**
     * Keeps an offset at or after the first entry, or a percentage between 0 and 100.
     */
    private function bounded(int $offset): int
    {
        if (!$this->asPercentage) {
            return max(
                1,
                $offset,
            );
        }

        return min(
            100,
            max(
                0,
                $offset,
            ),
        );
    }

    /**
     * Moves on from a typedown target at the position the server reported for it.
     */
    private function leaveTypedown(): void
    {
        if ($this->value === null) {
            return;
        }
        $this->offset = $this->position() ?? $this->offset;
        $this->value = null;
    }

    /**
     * The server's last content count, read as zero when there is none or it is below the protocol's lower bound.
     */
    private function listCount(): int
    {
        return max(
            0,
            (int) $this->control?->getCount(),
        );
    }
}
