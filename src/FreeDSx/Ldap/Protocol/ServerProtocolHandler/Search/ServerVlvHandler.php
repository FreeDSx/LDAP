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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Control\Vlv\VlvResponseControl;
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldSortKeyFilter;
use FreeDSx\Ldap\Server\Operation\SearchOperationResult;
use FreeDSx\Ldap\Server\PasswordPolicy\EffectivePolicyAttribute;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Vlv\ValueTarget;
use FreeDSx\Ldap\Server\Vlv\ValueTargetValidator;
use FreeDSx\Ldap\Server\Vlv\VlvRefusedException;
use FreeDSx\Ldap\Server\Vlv\VlvRequest;
use FreeDSx\Ldap\Server\Vlv\VlvWindow;
use FreeDSx\Ldap\Server\Vlv\VlvWindowReader;

/**
 * Serves a VLV search, returning the window of the sorted list around a target (draft-ietf-ldapext-ldapv3-vlv-09).
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerVlvHandler implements ServerProtocolHandlerInterface
{
    use ServerSearchTrait;

    public function __construct(
        private VlvWindowReader $windows,
        private Schema $schema,
        private WithheldSortKeyFilter $withheldSortKeys,
        private ValueTargetValidator $valueTargets,
        private EffectivePolicyAttribute $effectivePolicy,
    ) {}

    /**
     * @inheritDoc
     */
    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $request = $this->getSearchRequestFromMessage($message);
        $this->assertBaseDnProvided($request);
        $this->refuseCriticalPaging($message);
        $sortControl = $this->sortingControl($message) ?? new SortingControl();
        $sentKeys = $sortControl->getSortKeys();
        $sortResponse = $this->sortResultThenStrip(
            $sortControl,
            $this->schema,
            $this->withheldSortKeys,
            $token,
        );
        $vlv = $this->vlvRequestFor(
            $message,
            $sentKeys,
            $sortControl,
            $sortResponse,
        );

        $window = $this->windows->read(
            $request,
            $this->vlvControlsForBackend(
                $message,
                $sortResponse,
                $vlv,
            ),
            $vlv,
            $token,
            $message,
        );

        return $this->windowStream(
            $message,
            $window,
            new Entries(...$this->effectivePolicy->addTo(
                $window->entries,
                $request,
                $token,
            )),
            $sortResponse,
        );
    }

    /**
     * Storage reads the primary sort key only for a typedown that compares it, signalled by passing the VLV control on.
     *
     * @throws OperationException
     */
    private function vlvControlsForBackend(
        LdapMessageRequest $message,
        SortingResponseControl $sortResponse,
        VlvRequest $vlv,
    ): ControlBag {
        $controls = $this->controlsForBackend(
            $message,
            $sortResponse,
        );
        if (!$vlv->target instanceof ValueTarget || $vlv->target->isConcealed) {
            return $controls;
        }

        return $controls->add($this->vlvControl($message));
    }

    /**
     * A critical paging control asks for a combination that cannot be performed.
     *
     * @throws OperationException
     */
    private function refuseCriticalPaging(LdapMessageRequest $message): void
    {
        $paging = $message->controls()->get(Control::OID_PAGING);
        if ($paging === null || !$paging->getCriticality()) {
            return;
        }

        throw new OperationException(
            'A VLV search cannot also be paged.',
            ResultCode::PROTOCOL_ERROR,
        );
    }

    /**
     * @throws OperationException
     */
    private function vlvControl(LdapMessageRequest $message): VlvControl
    {
        $control = $message->controls()->get(Control::OID_VLV);
        if (!$control instanceof VlvControl) {
            throw new OperationException(
                'The VLV control was expected, but not received.',
                ResultCode::PROTOCOL_ERROR,
            );
        }

        return $control;
    }

    /**
     * The request the VLV control makes over a list it can order, once the withheld sort keys are stripped.
     *
     * @param SortKey[] $sentKeys
     * @throws OperationException
     */
    private function vlvRequestFor(
        LdapMessageRequest $message,
        array $sentKeys,
        SortingControl $sortControl,
        SortingResponseControl $sortResponse,
    ): VlvRequest {
        $vlv = VlvRequest::fromControl(
            $this->vlvControl($message),
            $sentKeys,
            $sortControl->getSortKeys(),
        );
        $this->assertSortable(
            $sortControl,
            $sortResponse,
        );

        if ($vlv->target instanceof ValueTarget) {
            $this->valueTargets->assertValid($vlv->target);
        }

        return $vlv;
    }

    /**
     * A critical sort fails as unavailable, while a non-critical one fails only the list it cannot order (RFC 2891 §2).
     *
     * @throws OperationException
     */
    private function assertSortable(
        SortingControl $sortControl,
        SortingResponseControl $sortResponse,
    ): void {
        if ($sortResponse->getResult() === ResultCode::SUCCESS) {
            return;
        }

        if ($sortControl->getCriticality()) {
            throw new OperationException(
                'The requested sort could not be performed.',
                ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
                controls: new ControlBag($sortResponse),
            );
        }

        throw new VlvRefusedException(
            $sortResponse->getResult() === ResultCode::INAPPROPRIATE_MATCHING
                ? ResultCode::INAPPROPRIATE_MATCHING
                : ResultCode::UNWILLING_TO_PERFORM,
            'The VLV list cannot be ordered by the requested sort.',
            sortResponse: $sortResponse,
        );
    }

    private function windowStream(
        LdapMessageRequest $message,
        VlvWindow $window,
        Entries $entries,
        SortingResponseControl $sortResponse,
    ): ResponseStream {
        $result = $window->isSizeLimited
            ? SearchResult::makeSizeLimitResult($entries)
            : SearchResult::makeSuccessResult($entries);

        // A pre-collected, bounded window is bulk-sent without mid-window cancel polling.
        return ResponseStream::of(
            $this->heldUntilWritten(
                $this->buildResponseStream(
                    $result,
                    $message->getMessageId(),
                    new Cancellation(),
                    new VlvResponseControl(
                        offset: $window->targetPosition,
                        count: $window->contentCount,
                        result: ResultCode::SUCCESS,
                    ),
                    $sortResponse,
                ),
                $window->held,
            ),
            SearchOperationResult::success(
                $message,
                $entries->count(),
            ),
        );
    }
}
